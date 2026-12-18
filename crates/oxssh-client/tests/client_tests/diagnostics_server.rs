//! Loopback SSH2 and QUIC servers sharing an ephemeral identity.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use tokio::process::Command;

use oxssh_core::{ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use oxssh_ssh2::{SessionRequestReply, Ssh2ServerAuth, Ssh2ServerConfig, Ssh2ServerEvent};
use oxssh_transport::{
    DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
};
use rand::RngCore;

pub(super) struct Fixture {
    server: DualServer,
    port: u16,
    server_driver: tokio::task::JoinHandle<()>,
    ssh2_driver: tokio::task::JoinHandle<()>,
    pub(super) tmp_dir: PathBuf,
    key_path: PathBuf,
}

pub(super) async fn start() -> Fixture {
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-diag").unwrap());
    let pub_line = user_key.public_key().to_openssh().unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&pub_line);

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier.clone()),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;

    let ssh2_cfg = Ssh2ServerConfig::new(
        vec![host_key.private_key().clone()],
        Ssh2ServerAuth::authorized_keys(verifier),
    );

    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        Some(ssh2_cfg),
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    let server_driver = tokio::spawn(async move {
        let mut sid_counter: u8 = 1;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send, mut recv, ..
            } = ev
            {
                let tag = sid_counter;
                sid_counter = sid_counter.wrapping_add(1);
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([tag; 16]),
                            resume_secret: ResumeSecret([0x11; 32]),
                        },
                    )
                    .await;
                    while let Ok(msg) = read_message(&mut recv).await {
                        if let OxMessage::ExecRequest { command } = msg {
                            let reply = format!("ok:{command}\n").into_bytes();
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: reply,
                                },
                            )
                            .await;
                            let _ =
                                write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                            let _ = send.finish();
                            break;
                        }
                    }
                });
            }
        }
    });

    let ssh2_driver = tokio::spawn(async move {
        while let Some(ev) = backends.ssh2_rx.recv().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let cmd_str = String::from_utf8_lossy(&command).into_owned();
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    tokio::spawn(async move {
                        let _ = session_handle
                            .data(channel_id, format!("ssh2:{cmd_str}\n").into_bytes())
                            .await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                _ => {}
            }
        }
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-diag-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(
        &key_path,
        user_key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    Fixture {
        server,
        port,
        server_driver,
        ssh2_driver,
        tmp_dir,
        key_path,
    }
}

impl Fixture {
    pub(super) fn run_case(
        &self,
        extra_before: &[&str],
        extra_after_host: &[&str],
        rust_log: Option<&str>,
    ) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxssh"));
        cmd.env_remove("RUST_LOG")
            .env_remove("SSH_AUTH_SOCK")
            .env("OXSSH_CONFIG_DIR", &self.tmp_dir);
        if let Some(rl) = rust_log {
            cmd.env("RUST_LOG", rl);
        }
        cmd.args([
            "-F",
            "none",
            "-p",
            &self.port.to_string(),
            "-i",
            &self.key_path.to_string_lossy(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "TcpCompanion=no",
            "-o",
            "IdentitiesOnly=yes",
        ]);
        cmd.args(extra_before);
        cmd.arg("alice@127.0.0.1");
        cmd.args(extra_after_host);
        cmd.arg("true");
        cmd
    }

    pub(super) async fn run_ssh2(&self) -> (PathBuf, std::process::Output) {
        let port = self.port;
        let cfg_path = self.tmp_dir.join("ssh_config");
        let cfg = format!(
            "Host ssh2diag\n  HostName 127.0.0.1\n  User alice\n  Port {port}\n  IdentityFile {}\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  BatchMode yes\n  TransportMode ssh2\n  LogLevel DEBUG1\n",
            self.key_path.display()
        );
        std::fs::write(&cfg_path, cfg).unwrap();
        let out_ssh2 = Command::new(env!("CARGO_BIN_EXE_oxssh"))
            .env_remove("RUST_LOG")
            .env_remove("SSH_AUTH_SOCK")
            .env("OXSSH_CONFIG_DIR", &self.tmp_dir)
            .args(["-F", &cfg_path.to_string_lossy(), "ssh2diag", "hello"])
            .output()
            .await
            .expect("run oxssh ssh2 config LogLevel=DEBUG1");

        (cfg_path, out_ssh2)
    }

    pub(super) async fn shutdown(self) {
        self.ssh2_driver.abort();
        self.server_driver.abort();
        self.server.shutdown().await;
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}
