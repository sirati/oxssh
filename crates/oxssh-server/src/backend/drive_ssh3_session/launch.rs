//! Consume request metadata up to the SSH3 request that starts a process.
use super::*;

pub(super) enum Ssh3Launch {
    Shell,
    Exec(String),
    Subsystem(String),
}

pub(super) struct LaunchRequest {
    pub(super) launch: Ssh3Launch,
    pub(super) pty_spec: Option<SpawnPtySpec>,
    pub(super) client_env: Vec<(String, String)>,
}

pub(super) async fn receive(
    session: &mut Ssh3ServerSession,
    effective: &EffectiveServerConfig,
    permissions: &AuthorizedPermissions,
) -> Option<LaunchRequest> {
    let mut pty_spec: Option<SpawnPtySpec> = None;
    let mut client_env: Vec<(String, String)> = Vec::new();

    let launch = loop {
        match session.recv_message().await {
            Ok(Some(Ssh3ChannelMessage::Request { request, .. })) => match request {
                Ssh3ChannelRequest::Env { name, value } => {
                    if effective.is_env_accepted(&name) {
                        client_env.push((name, value));
                    }
                }
                Ssh3ChannelRequest::PtyReq {
                    term,
                    cols,
                    rows,
                    pixel_width,
                    pixel_height,
                    ..
                } => {
                    if effective.permit_tty && permissions.allow_pty {
                        pty_spec = Some(SpawnPtySpec {
                            term,
                            size: WindowSize {
                                cols,
                                rows,
                                pixel_width,
                                pixel_height,
                            },
                        });
                    }
                }
                Ssh3ChannelRequest::Shell => break Ssh3Launch::Shell,
                Ssh3ChannelRequest::Exec { command } => break Ssh3Launch::Exec(command),
                Ssh3ChannelRequest::Subsystem { name } => break Ssh3Launch::Subsystem(name),
                _ => {}
            },
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return None,
        }
    };

    Some(LaunchRequest {
        launch,
        pty_spec,
        client_env,
    })
}
