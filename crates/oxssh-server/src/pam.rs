//! Linux PAM integration. Authentication callbacks run in short-lived workers,
//! never in the Tokio daemon. Only a dedicated command wrapper may open a
//! local transaction and rely on the process state installed by its modules.
use oxssh_core::{OxError, Result};
use std::net::IpAddr;

#[cfg(target_os = "linux")]
mod worker;
#[cfg(target_os = "linux")]
use worker::Worker;

fn denied() -> OxError {
    OxError::AuthFailed("PAM authorization denied".into())
}

#[cfg(not(target_os = "linux"))]
fn unavailable() -> OxError {
    OxError::Unsupported("UsePAM requires Linux-PAM".into())
}

pub fn validate() -> Result<()> {
    #[cfg(target_os = "linux")]
    return oxssh_platform::pam::validate();
    #[cfg(not(target_os = "linux"))]
    Err(unavailable())
}

/// Executed by the internal --pam-worker role before starting Tokio.
pub fn run_worker() -> Result<()> {
    #[cfg(target_os = "linux")]
    return worker::serve();
    #[cfg(not(target_os = "linux"))]
    Err(unavailable())
}

/// The bool indicates whether the user should see their input.
pub enum Step {
    Prompts(Vec<(String, bool)>),
    Accepted,
}

pub struct Interactive {
    #[cfg(target_os = "linux")]
    worker: Worker,
    #[cfg(target_os = "linux")]
    expected: usize,
}

impl Interactive {
    pub fn start(user: &str, peer: IpAddr) -> Result<(Self, Step)> {
        Self::begin(user, peer, true, None)
    }

    fn begin(
        user: &str,
        peer: IpAddr,
        authenticate: bool,
        tty: Option<&str>,
    ) -> Result<(Self, Step)> {
        #[cfg(target_os = "linux")]
        {
            let worker = Worker::spawn(user, peer, authenticate, tty)?;
            let mut session = Self {
                worker,
                expected: 0,
            };
            let step = session.next_step()?;
            Ok((session, step))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (user, peer, authenticate, tty);
            Err(unavailable())
        }
    }

    #[cfg(target_os = "linux")]
    fn next_step(&mut self) -> Result<Step> {
        let step = self.worker.receive_step()?;
        self.expected = match &step {
            Step::Prompts(prompts) => prompts.len(),
            Step::Accepted => 0,
        };
        Ok(step)
    }

    /// Retain the same worker while the caller waits for the next answer.
    pub fn respond(&mut self, responses: &[String]) -> Result<Step> {
        #[cfg(target_os = "linux")]
        {
            if self.expected == 0 || responses.len() != self.expected {
                return Err(denied());
            }
            self.worker.answers(responses)?;
            self.next_step()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = responses;
            Err(unavailable())
        }
    }

    pub fn open(self, tty: Option<&str>) -> Result<PamSession> {
        #[cfg(target_os = "linux")]
        {
            if self.expected != 0 {
                return Err(denied());
            }
            self.worker.open(tty)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tty;
            Err(unavailable())
        }
    }
}

/// Non-interactive SSH password auth can answer only one hidden prompt.
/// Never replay the user's password into a later OTP or password-change prompt.
fn authorize(
    user: &str,
    peer: IpAddr,
    password: Option<&str>,
    tty: Option<&str>,
) -> Result<Interactive> {
    if password.is_some_and(|s| s.is_empty() || s.len() > 511 || s.contains('\0')) {
        return Err(denied());
    }
    let (mut interactive, step) = Interactive::begin(user, peer, password.is_some(), tty)?;
    match step {
        Step::Accepted => Ok(interactive),
        Step::Prompts(prompts) if prompts.len() == 1 && !prompts[0].1 => {
            let password = password.ok_or_else(denied)?;
            let reply = zeroize::Zeroizing::new(password.to_string());
            match interactive.respond(std::slice::from_ref(&reply))? {
                Step::Accepted => Ok(interactive),
                Step::Prompts(_) => Err(denied()),
            }
        }
        _ => Err(denied()),
    }
}

pub fn authenticate(user: &str, peer: IpAddr, password: &str) -> Result<()> {
    authorize(user, peer, Some(password), None).map(drop)
}

pub fn account(user: &str, peer: IpAddr) -> Result<()> {
    authorize(user, peer, None, None).map(drop)
}

/// Process-isolated transaction guard for services that require session
/// accounting but do not execute a child within the PAM worker's namespace.
pub struct PamSession {
    #[cfg(target_os = "linux")]
    _worker: Worker,
    env: Vec<(String, String)>,
}

impl PamSession {
    pub fn environment(&self) -> &[(String, String)] {
        &self.env
    }
}

pub fn login(
    user: &str,
    peer: IpAddr,
    password: Option<&str>,
    tty: Option<&str>,
) -> Result<PamSession> {
    authorize(user, peer, password, tty)?.open(tty)
}

pub fn open_session(user: &str, peer: IpAddr, tty: Option<&str>) -> Result<PamSession> {
    login(user, peer, None, tty)
}

/// Keep this guard in the command supervisor until the child exits.
pub struct LocalPamSession {
    #[cfg(target_os = "linux")]
    _transaction: oxssh_platform::pam::Transaction,
    env: Vec<(String, String)>,
}

impl LocalPamSession {
    pub fn environment(&self) -> &[(String, String)] {
        &self.env
    }
}

/// Only for a dedicated, single-session child process. PAM modules may change
/// process credentials, limits and namespaces. Never call this in the daemon.
pub fn open_local(user: &str, peer: IpAddr, tty: Option<&str>) -> Result<LocalPamSession> {
    #[cfg(target_os = "linux")]
    {
        let mut tx = oxssh_platform::pam::Transaction::authorize(
            user,
            peer,
            tty,
            false,
            Box::new(|_| Err(denied())),
        )?;
        tx.open(tty)?;
        let env = tx.environment()?;
        Ok(LocalPamSession {
            _transaction: tx,
            env,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (user, peer, tty);
        Err(unavailable())
    }
}
