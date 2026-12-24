use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

pub(super) fn gen_key_file(dir: &Path) -> (PrivateKey, PathBuf) {
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("ed25519 key");
    let path = dir.join("id_ed25519");
    std::fs::write(
        &path,
        key.to_openssh(LineEnding::LF).expect("openssh").as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (key, path)
}

pub(super) fn snapshot_all_text(snap: &oxssh_term::ScreenSnapshot) -> String {
    let mut out = String::new();
    for r in 0..snap.rows {
        out.push_str(&snap.row_text(r));
        out.push('\n');
    }
    out
}

/// Deterministic 3-hop relay harness wiring:
/// `OuterClient (LocalEchoPredictor Auto 40ms + ClientScreenDecoder)`
///   `--(5ms LAN)--> JumpHost (ScreenDiffEngine + OXSSH_NESTED_SOCK + NestedRelayState)`
///   `--(real PTY + 0600 Unix socket)--> InnerOxssh (real oxssh binary)`
///   `--(real SSHv2)--> StockSsh2Target`.
pub(super) struct ThreeHopHarness {
    pub(super) nested_sock_path: PathBuf,
    sock_in_rx: mpsc::Receiver<Option<AnsiExtMessage>>,
    sock_reply_tx: mpsc::Sender<AnsiExtMessage>,
    pub(super) jump_engine: ScreenDiffEngine,
    pub(super) jump_parser: AnsiExtStreamParser,
    pub(super) jump_relay: NestedRelayState,
    pub(super) outer_decoder: ClientScreenDecoder,
    pub(super) outer_predictor: LocalEchoPredictor,
    pub(super) outer_screen: TerminalMirror,
    pub(super) outer_lan_rtt_ms: f64,
    pub(super) inner_rtt_ms: f64,
    pub(super) raw_jump_pty_log: Vec<u8>,
    pub(super) saw_session_begin: bool,
    pub(super) saw_metrics_hint: bool,
    pub(super) saw_pw_suppress: bool,
    pub(super) saw_pw_lift: bool,
    pub(super) saw_alt_suppress: bool,
    pub(super) saw_alt_lift: bool,
    pub(super) saw_session_end: bool,
}

impl ThreeHopHarness {
    pub(super) fn new(tmp_dir: &Path) -> Self {
        let win = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let _ = std::fs::set_permissions(tmp_dir, std::fs::Permissions::from_mode(0o700));
        let nested_sock_path = tmp_dir.join("nested.sock");
        let _ = std::fs::remove_file(&nested_sock_path);
        let listener = UnixListener::bind(&nested_sock_path).expect("bind OXSSH_NESTED_SOCK");
        std::fs::set_permissions(&nested_sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        let (sock_in_tx, sock_in_rx) = mpsc::channel::<Option<AnsiExtMessage>>(128);
        let (sock_reply_tx, mut sock_reply_rx) = mpsc::channel::<AnsiExtMessage>(64);
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut hdr = [0u8; 4];
            loop {
                tokio::select! {
                    biased;
                    maybe_reply = sock_reply_rx.recv() => {
                        let Some(reply) = maybe_reply else { break; };
                        if let Ok(json) = serde_json::to_vec(&reply) {
                            let _ = stream.write_all(&(json.len() as u32).to_be_bytes()).await;
                            let _ = stream.write_all(&json).await;
                            let _ = stream.flush().await;
                        }
                    }
                    res = stream.read_exact(&mut hdr) => {
                        if res.is_err() {
                            let _ = sock_in_tx.send(None).await;
                            break;
                        }
                        let len = u32::from_be_bytes(hdr) as usize;
                        let mut body = vec![0u8; len];
                        if stream.read_exact(&mut body).await.is_err() {
                            let _ = sock_in_tx.send(None).await;
                            break;
                        }
                        if let Ok(msg) = serde_json::from_slice::<AnsiExtMessage>(&body)
                            && sock_in_tx.send(Some(msg)).await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        let mut jump_relay = NestedRelayState::new(false, 80, 24, 500);
        jump_relay.set_outer_coordination(true);
        Self {
            nested_sock_path,
            sock_in_rx,
            sock_reply_tx,
            jump_engine: ScreenDiffEngine::new(win),
            jump_parser: AnsiExtStreamParser::new(true),
            jump_relay,
            outer_decoder: ClientScreenDecoder::new(win),
            outer_predictor: LocalEchoPredictor::new(win)
                .with_mode(PredictiveEchoMode::Auto)
                .with_auto_rtt_threshold_ms(40.0)
                .with_underline_predictions(true),
            outer_screen: TerminalMirror::new(win),
            outer_lan_rtt_ms: 5.0,
            inner_rtt_ms: 0.0,
            raw_jump_pty_log: Vec::new(),
            saw_session_begin: false,
            saw_metrics_hint: false,
            saw_pw_suppress: false,
            saw_pw_lift: false,
            saw_alt_suppress: false,
            saw_alt_lift: false,
            saw_session_end: false,
        }
    }

    pub(super) fn total_srtt_ms(&self) -> f64 {
        self.outer_lan_rtt_ms + self.inner_rtt_ms
    }

    pub(super) fn decoder_text(&self) -> String {
        snapshot_all_text(self.outer_decoder.snapshot())
    }

    pub(super) fn handle_sock_event(&mut self, ev: Option<AnsiExtMessage>) {
        match ev {
            Some(msg) => {
                let actions = self.jump_relay.handle_inner_message_from(msg, None, true);
                for reply in actions.reply_to_inner {
                    let _ = self.sock_reply_tx.try_send(reply);
                }
                for up in actions.forward_upstream {
                    self.handle_upstream(up);
                }
            }
            None => {
                if let Some(session_nonce) = self.jump_relay.reset_nested_session() {
                    self.handle_upstream(AnsiExtMessage::NestedSessionEnd { session_nonce });
                }
            }
        }
    }

    pub(super) fn pump_chunk(&mut self, chunk: &[u8], pty_tx: &mpsc::Sender<Vec<u8>>) {
        self.raw_jump_pty_log.extend_from_slice(chunk);
        self.jump_engine.feed_pty_output(chunk);

        let ext_bytes = self.jump_engine.take_oxssh_ext_bytes();
        if !ext_bytes.is_empty() {
            let (_, ext_msgs) = self.jump_parser.feed(&ext_bytes);
            for msg in ext_msgs {
                let actions = self.jump_relay.handle_inner_message(msg, None);
                for reply in actions.reply_to_inner {
                    if let Ok(frame) = encode_apc_frame(&reply) {
                        let _ = pty_tx.try_send(frame);
                    }
                }
                for up in actions.forward_upstream {
                    self.handle_upstream(up);
                }
            }
        }

        if let Some(frame) = self.jump_engine.render_motion_frame() {
            let encoded = frame.encode();
            let rendered = self
                .outer_decoder
                .decode_bytes(&encoded)
                .expect("decode diff");
            if !rendered.is_empty() {
                let display = self.outer_predictor.on_server_output(&rendered);
                self.outer_screen.feed(&display);
            }
        }
    }

    fn handle_upstream(&mut self, up: AnsiExtMessage) {
        match up {
            AnsiExtMessage::NestedSessionBegin { .. } => {
                self.saw_session_begin = true;
                let restore = self.outer_predictor.on_nested_session_transition();
                self.outer_screen.feed(&restore);
            }
            AnsiExtMessage::LinkMetricsHint { rtt_ms, .. } => {
                self.saw_metrics_hint = true;
                self.inner_rtt_ms = f64::from(rtt_ms);
            }
            AnsiExtMessage::NestedTermState {
                alt_screen,
                password_prompt,
                cursor_visible,
                mouse_mode,
                ..
            } => {
                let suppress = alt_screen || password_prompt || !cursor_visible || mouse_mode;
                let restore = self.outer_predictor.set_external_suppress(suppress);
                self.outer_screen.feed(&restore);
                if password_prompt {
                    self.saw_pw_suppress = true;
                } else if self.saw_pw_suppress && !alt_screen {
                    self.saw_pw_lift = true;
                }
                if alt_screen {
                    self.saw_alt_suppress = true;
                } else if self.saw_alt_suppress && !password_prompt {
                    self.saw_alt_lift = true;
                }
            }
            AnsiExtMessage::NestedSessionEnd { .. } => {
                self.saw_session_end = true;
                self.inner_rtt_ms = 0.0;
                let restore = self.outer_predictor.on_nested_session_transition();
                self.outer_screen.feed(&restore);
            }
            _ => {}
        }
    }

    pub(super) async fn pump_until(
        &mut self,
        inner: &mut PtyChild,
        wait: Duration,
        label: &str,
        mut pred: impl FnMut(&Self) -> bool,
    ) {
        timeout(wait, async {
            let mut pty_open = true;
            let mut sock_open = true;
            while !pred(self) && (pty_open || sock_open) {
                tokio::select! {
                    biased;
                    maybe_sock = self.sock_in_rx.recv(), if sock_open => {
                        match maybe_sock {
                            Some(ev) => self.handle_sock_event(ev),
                            None => sock_open = false,
                        }
                    }
                    maybe_chunk = inner.pty_rx.recv(), if pty_open => {
                        match maybe_chunk {
                            Some(chunk) => self.pump_chunk(&chunk, &inner.pty_tx),
                            None => pty_open = false,
                        }
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
        assert!(pred(self), "condition never satisfied for {label}");
    }
}
