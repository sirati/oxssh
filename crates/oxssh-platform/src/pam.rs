//! Own one Linux-PAM transaction in a dedicated authentication or session
//! process. Never run these potentially process-mutating calls on the daemon.
#![allow(unsafe_code)]
mod abi;
mod conversation;
#[cfg(test)]
mod tests;

use abi::{Api, Conversation, Handle, RHOST, TTY, USER};
pub use conversation::PromptHandler;
use oxssh_core::{OxError, Result};
use std::ffi::{CStr, CString, c_int};
use std::net::IpAddr;
use std::path::Path;
use std::ptr;

fn denied() -> OxError {
    OxError::AuthFailed("PAM authorization denied".into())
}

/// Validate the configured service exists instead of silently using PAM's
/// fallback 'other' stack. The library itself interprets includes and rules.
pub fn validate() -> Result<()> {
    Api::load()?;
    if !Path::new("/etc/pam.d/sshd").is_file() {
        return Err(OxError::Config("UsePAM requires /etc/pam.d/sshd".into()));
    }
    Ok(())
}

pub struct Transaction {
    api: Api,
    handle: Handle,
    // PAM copies the conversation structure, but borrows the pointed-to handler.
    _handler: Box<PromptHandler>,
    user: CString,
    authenticated: bool,
    established: bool,
    opened: bool,
    last_status: c_int,
}

impl Transaction {
    /// Authorize an SSH login. Skip only pam_authenticate when another
    /// mechanism already authenticated the user. Always run account policy.
    pub fn authorize(
        user: &str,
        peer: IpAddr,
        tty: Option<&str>,
        authenticate: bool,
        handler: PromptHandler,
    ) -> Result<Self> {
        Self::start(user, peer, tty, authenticate, handler, None)
    }

    fn start(
        user: &str,
        peer: IpAddr,
        tty: Option<&str>,
        authenticate: bool,
        handler: PromptHandler,
        confdir: Option<&CStr>,
    ) -> Result<Self> {
        if user.is_empty() || user.len() > 256 || user.chars().any(char::is_control) {
            return Err(denied());
        }
        let api = Api::load()?;
        let user = CString::new(user).map_err(|_| denied())?;
        let mut handler = Box::new(handler);
        let conv = Conversation {
            converse: conversation::converse,
            data: (&raw mut *handler).cast(),
        };
        let mut handle = ptr::null_mut();
        let status = match confdir {
            // SAFETY: libpam copies service, user and conversation. The callback
            // data lives in a stable allocation until after pam_end returns.
            #[cfg(test)]
            Some(dir) => unsafe {
                (api.start_confdir)(
                    c"sshd".as_ptr(),
                    user.as_ptr(),
                    &conv,
                    dir.as_ptr(),
                    &mut handle,
                )
            },
            #[cfg(not(test))]
            Some(_) => return Err(denied()),
            None => {
                if !Path::new("/etc/pam.d/sshd").is_file() {
                    return Err(OxError::Config("UsePAM requires /etc/pam.d/sshd".into()));
                }
                // SAFETY: valid C strings, callback and out pointer as above.
                unsafe { (api.start)(c"sshd".as_ptr(), user.as_ptr(), &conv, &mut handle) }
            }
        };
        if status != 0 || handle.is_null() {
            return Err(denied());
        }
        let mut tx = Self {
            api,
            handle,
            _handler: handler,
            user,
            authenticated: authenticate,
            established: false,
            opened: false,
            last_status: 0,
        };
        tx.set(RHOST, &peer.to_string())?;
        tx.set(TTY, tty.unwrap_or("ssh"))?;
        if authenticate {
            tx.run(tx.api.authenticate, abi::DISALLOW_NULL_AUTHTOK)?;
            tx.check_user()?;
        }
        // Never allow an expired account, including PAM_NEW_AUTHTOK_REQD.
        tx.run(tx.api.account, 0)?;
        tx.check_user()?;
        if authenticate {
            tx.establish()?;
        }
        Ok(tx)
    }

    fn set(&mut self, field: c_int, value: &str) -> Result<()> {
        if value.len() > 512 || value.chars().any(char::is_control) {
            return Err(denied());
        }
        let value = CString::new(value).map_err(|_| denied())?;
        // SAFETY: field is a string item; PAM copies it during the call.
        self.last_status =
            unsafe { (self.api.set_item)(self.handle, field, value.as_ptr().cast()) };
        if self.last_status != 0 {
            return Err(denied());
        }
        Ok(())
    }

    fn run(&mut self, action: abi::Action, flags: c_int) -> Result<()> {
        // SAFETY: the unique transaction owns a valid PAM handle and the
        // dynamic library providing action remains loaded throughout.
        self.last_status = unsafe { action(self.handle, flags) };
        if self.last_status != 0 {
            return Err(denied());
        }
        Ok(())
    }

    fn check_user(&mut self) -> Result<()> {
        let mut value = ptr::null();
        // SAFETY: PAM_USER returns a borrowed C string, valid until the
        // next call. Refuse identity remapping across the SSH policy check.
        let status = unsafe { (self.api.get_item)(self.handle, USER, &mut value) };
        if status != 0
            || value.is_null()
            || unsafe { CStr::from_ptr(value.cast()) } != self.user.as_c_str()
        {
            self.last_status = 26; // PAM_ABORT
            return Err(denied());
        }
        Ok(())
    }

    fn establish(&mut self) -> Result<()> {
        // Public-key logins never ran pam_authenticate. A password-disabled
        // sshd stack can validly have "auth required pam_deny.so", whose
        // pam_setcred returns PAM_CRED_ERR without any credentials to issue.
        // Never ignore an error for an actual PAM authentication transaction.
        match self.run(self.api.setcred, abi::ESTABLISH_CRED) {
            Ok(()) => self.established = true,
            Err(_) if !self.authenticated && self.last_status == 17 => (),
            Err(e) => return Err(e),
        }
        self.check_user()
    }

    /// The caller must retain this handle until the session terminates.
    pub fn open(&mut self, tty: Option<&str>) -> Result<()> {
        if self.opened {
            return Err(denied());
        }
        if let Some(tty) = tty {
            self.set(TTY, tty)?;
        }
        if !self.established {
            self.establish()?;
        }
        self.run(self.api.open, 0)?;
        self.opened = true;
        self.check_user()
    }

    /// Return the bounded PAM environment; the caller must apply its
    /// session-specific variable policy before supplying it to the command.
    pub fn environment(&self) -> Result<Vec<(String, String)>> {
        if !self.opened {
            return Err(denied());
        }
        // SAFETY: pam_getenvlist allocates a null-terminated vector of
        // duplicated strings. Each allocation and the list must be freed.
        unsafe {
            let list = (self.api.getenvlist)(self.handle);
            if list.is_null() {
                return Err(denied());
            }
            let mut vars = Vec::new();
            let mut at = list;
            let mut total = 0usize;
            while !(*at).is_null() {
                let text = CStr::from_ptr(*at);
                total = total.saturating_add(text.count_bytes());
                if total <= 65536
                    && vars.len() < 256
                    && let Ok(pair) = text.to_str()
                    && let Some((key, value)) = pair.split_once('=')
                    && !key.is_empty()
                {
                    vars.push((key.to_owned(), value.to_owned()));
                }
                libc::free((*at).cast());
                at = at.add(1);
            }
            libc::free(list.cast());
            if total > 65536 {
                return Err(denied());
            }
            Ok(vars)
        }
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        // SAFETY: close only successfully established phases, once, in
        // reverse order. The library and conversation remain alive here.
        unsafe {
            if self.opened {
                (self.api.close)(self.handle, 0);
            }
            if self.established {
                (self.api.setcred)(self.handle, abi::DELETE_CRED);
            }
            (self.api.end)(self.handle, self.last_status);
        }
    }
}
