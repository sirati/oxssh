//! Per-child exec attachments. Only a successful grant-checked spawn can
//! register a holder. Neither a path nor a session ID is accepted for IO.
use super::*;
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_session::{SessionAttachment, SessionDataChunk, SessionEvent, SessionRegistryHandle};
use tokio::time::timeout;

// Leave room in the parent's 64 request slots for input and authentication
// even when every attachment has an outstanding read.
const LIMIT: usize = 32;
const LEASE: Duration = Duration::from_secs(30);

#[derive(Clone, Serialize, Deserialize)]
pub enum Input {
    Read,
    Data(u64, Vec<u8>),
    Ack(u64),
    Signal(String),
    Close,
    Terminate,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Output {
    Ready,
    Data(SessionDataChunk),
    Exit(i32),
    Closed,
}

type Reply = oneshot::Sender<Result<Output>>;
type Request = (Input, Reply);
enum Route {
    Open(
        ResumeSecret,
        mpsc::Sender<Request>,
        oneshot::Sender<Result<()>>,
    ),
    Io(ResumeSecret, Request),
}

fn denied() -> OxError {
    OxError::PermissionDenied("invalid or unavailable exec attachment".into())
}

#[derive(Clone)]
pub(super) struct Broker(mpsc::Sender<Route>);

impl Broker {
    pub(super) fn new() -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut active = Vec::<(ResumeSecret, mpsc::Sender<Request>)>::new();
            while let Some(route) = rx.recv().await {
                active.retain(|(_, tx)| !tx.is_closed());
                match route {
                    Route::Open(key, tx, reply) => {
                        if active.len() >= LIMIT {
                            let _ = reply.send(Err(denied()));
                        } else {
                            active.push((key, tx));
                            let _ = reply.send(Ok(()));
                        }
                    }
                    Route::Io(key, req) => {
                        let (_, reply) = match active.iter().find(|(k, _)| k == &key) {
                            Some((_, tx)) => match tx.try_send(req) {
                                Ok(()) => continue,
                                Err(e) => e.into_inner(),
                            },
                            None => req,
                        };
                        let _ = reply.send(Err(denied()));
                    }
                }
            }
        });
        Self(tx)
    }

    pub(super) async fn dispatch(
        &self,
        auth: &PrivsepAuthHandle,
        grants: &mpsc::Sender<exec_grants::Action>,
        req: PrivsepRequest,
    ) -> Result<PrivsepResponse> {
        if let PrivsepRequest::ExecIo(key, input) = req {
            return self.io(key, input).await.map(PrivsepResponse::ExecIo);
        }
        let PrivsepRequest::SpawnSession(ref spawn) = req else {
            return exec_grants::dispatch(auth, grants, req).await;
        };
        let owner = spawn.persist.then(|| spawn.username.clone());
        // Reserve before starting a command so saturation cannot orphan a process.
        let slot = self.reserve().await?;
        let mut response = exec_grants::dispatch(auth, grants, req).await?;
        if let PrivsepResponse::SessionSpawned(info) = &mut response {
            Self::attach(info, owner.as_deref(), slot).await?;
        }
        Ok(response)
    }

    async fn reserve(&self) -> Result<(ResumeSecret, mpsc::Receiver<Request>)> {
        let key = generate_resume_secret()?;
        let (tx, rx) = mpsc::channel(4);
        ask(&self.0, |reply| Route::Open(key.clone(), tx, reply)).await??;
        Ok((key, rx))
    }

    async fn attach(
        info: &mut SpawnedSessionInfo,
        owner: Option<&str>,
        (key, rx): (ResumeSecret, mpsc::Receiver<Request>),
    ) -> Result<()> {
        let secret = info.resume_secret.clone();
        let registry = SessionRegistryHandle::spawn();
        if let Some(handle) = info.local_handle.take() {
            registry.register_local(handle).await?;
        } else {
            let dir = info
                .ipc_path
                .as_deref()
                .and_then(Path::parent)
                .ok_or_else(denied)?;
            registry.discover_surviving_sessions(dir).await?;
        }
        let att = registry
            .resume_for(info.session_id, secret, 0, owner)
            .await?;
        info.ipc_path = None;
        info.relay = Some(key);
        tokio::spawn(serve_attachment(att, rx, owner.is_some()));
        Ok(())
    }

    async fn io(&self, key: ResumeSecret, input: Input) -> Result<Output> {
        ask(&self.0, |reply| Route::Io(key, (input, reply))).await?
    }
}

async fn serve_attachment(
    mut att: SessionAttachment,
    mut rx: mpsc::Receiver<Request>,
    persist: bool,
) {
    // At most one outstanding read. Keep handling stdin while stdout is idle.
    let mut read: Option<Reply> = None;
    let mut terminate = !persist;
    loop {
        tokio::select! {
            req = rx.recv() => {
                let Some((input, reply)) = req else { break };
                if matches!(input, Input::Read) && read.is_none() {
                    read = Some(reply);
                    continue;
                }
                if matches!(input, Input::Close | Input::Terminate) {
                    terminate |= matches!(input, Input::Terminate);
                    let _ = reply.send(Ok(Output::Closed));
                    break;
                }
                let result = timeout(LEASE, async { match input {
                    Input::Data(seq, data) if data.len() <= MAX_FRAME_BYTES / 8 => att.send_input(seq, data).await.map(|_| Output::Ready),
                    Input::Ack(offset) => att.send_ack(offset).await.map(|_| Output::Ready),
                    Input::Signal(signal) if signal.len() <= 64 => att.send_signal(&signal).await.map(|_| Output::Ready),
                    _ => Err(denied()),
                }}).await;
                let Ok(result) = result else { break };
                let _ = reply.send(result);
            }
            event = timeout(Duration::from_secs(1), att.next_event()), if read.is_some() => {
                let output = match event {
                    Err(_) => Output::Ready,
                    Ok(Some(SessionEvent::Data(chunk))) => Output::Data(chunk),
                    Ok(Some(SessionEvent::ExitStatus(code))) => Output::Exit(code),
                    _ => Output::Closed,
                };
                let done = matches!(output, Output::Exit(_) | Output::Closed);
                let _ = read.take().unwrap().send(Ok(output));
                if done { break; }
            }
            _ = tokio::time::sleep(LEASE), if read.is_none() => break,
        }
    }
    drop(rx);
    if terminate {
        let _ = att.terminate().await;
    } else {
        let _ = att.detach().await;
    }
}

impl PrivsepAuthHandle {
    async fn exec_io(&self, key: &ResumeSecret, input: Input) -> Result<Output> {
        match self
            .send_request(PrivsepRequest::ExecIo(key.clone(), input))
            .await?
        {
            PrivsepResponse::ExecIo(output) => Ok(output),
            _ => Err(denied()),
        }
    }

    pub(crate) async fn bridge_exec(
        &self,
        key: ResumeSecret,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let stopped = send.stopped();
        let upload = async {
            loop {
                let input = match read_message(&mut recv).await {
                    Ok(OxMessage::SessionInput { seq, payload })
                        if payload.len() <= MAX_FRAME_BYTES / 8 =>
                    {
                        Input::Data(seq, payload)
                    }
                    Ok(OxMessage::SessionInput { .. }) => return Input::Close,
                    Ok(OxMessage::SessionAck { acked_offset }) => Input::Ack(acked_offset),
                    Ok(OxMessage::SignalRequest { signal }) if signal.len() <= 64 => {
                        Input::Signal(signal)
                    }
                    Ok(OxMessage::SessionEnd { .. }) => return Input::Terminate,
                    Ok(_) => continue,
                    // A client may finish stdin before the command exits.
                    Err(_) => std::future::pending().await,
                };
                // A late ack can race the final exit response. Let the reader drain it.
                if self.exec_io(&key, input).await.is_err() {
                    return std::future::pending().await;
                }
            }
        };
        let download = async {
            loop {
                let msg = match self.exec_io(&key, Input::Read).await {
                    Ok(Output::Ready) => continue,
                    Ok(Output::Data(chunk)) => chunk.to_ox_message(false, 0),
                    Ok(Output::Exit(code)) => {
                        let _ = write_message(&mut send, &OxMessage::ExitStatus { code }).await;
                        break;
                    }
                    _ => break,
                };
                if write_message(&mut send, &msg).await.is_err() {
                    break;
                }
            }
        };
        let close = tokio::select! {
            action = upload => action,
            _ = download => Input::Close,
            _ = stopped => Input::Close,
        };
        let _ = send.finish();
        let _ = self.exec_io(&key, close).await;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    async fn holder() -> (SessionHolderHandle, SpawnedSessionInfo, PathBuf) {
        let dir = PathBuf::from(format!("/tmp/oxb-{}", generate_session_id().unwrap()));
        let config = SessionConfig::new("broker test")
            .unwrap()
            .with_ipc_dir(&dir)
            .with_expected_peer_uid(current_euid());
        let mut info = SpawnedSessionInfo {
            session_id: config.session_id,
            resume_secret: config.resume_secret.clone(),
            ipc_path: None,
            direct_endpoint: None,
            local_handle: None,
            relay: None,
        };
        let handle = SessionHolder::spawn(
            config,
            SessionCommand::PipedShell {
                command: "read line; printf '%s' \"$line\"; exit 7".into(),
                env: vec![],
                cwd: None,
                user_drop: None,
            },
        )
        .unwrap();
        info.ipc_path = handle.ipc_path().map(Path::to_path_buf);
        (handle, info, dir)
    }

    #[tokio::test]
    async fn holder_io_requires_fresh_child_scoped_capability() {
        let (_handle, mut info, dir) = holder().await;
        let broker = Broker::new();
        assert!(
            Broker::attach(
                &mut info,
                Some("wrong-owner"),
                broker.reserve().await.unwrap()
            )
            .await
            .is_err()
        );
        Broker::attach(&mut info, None, broker.reserve().await.unwrap())
            .await
            .unwrap();
        assert!(info.ipc_path.is_none());
        let key = info.relay.unwrap();
        assert!(
            broker
                .io(info.resume_secret, Input::Terminate)
                .await
                .is_err()
        );
        assert!(Broker::new().io(key.clone(), Input::Read).await.is_err());
        let mut bytes = vec![];
        timeout(Duration::from_secs(5), async {
            let read = broker.io(key.clone(), Input::Read);
            let write = broker.io(key.clone(), Input::Data(1, b"hello\n".to_vec()));
            let (mut output, sent) = tokio::join!(read, write);
            sent.unwrap();
            loop {
                match output.unwrap() {
                    Output::Data(chunk) => bytes.extend(chunk.payload),
                    Output::Exit(7) => break,
                    Output::Ready => (),
                    _ => panic!("unexpected broker output"),
                }
                output = broker.io(key.clone(), Input::Read).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(bytes, b"hello");
        assert!(broker.io(key, Input::Read).await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn child_disconnect_terminates_ephemeral_holder() {
        let (handle, mut info, dir) = holder().await;
        let broker = Broker::new();
        Broker::attach(&mut info, None, broker.reserve().await.unwrap())
            .await
            .unwrap();
        drop(broker);
        timeout(Duration::from_secs(5), async {
            while handle.info().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
