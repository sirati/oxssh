//! Linux-PAM application ABI from security/pam_appl.h and _pam_types.h.
//! Load only when requested. A missing runtime must never trigger shadow fallback.
#![allow(unsafe_code)]
use libloading::Library;
use oxssh_core::{OxError, Result};
use std::ffi::{c_char, c_int, c_void};

pub(super) type Handle = *mut c_void;
pub(super) type Action = unsafe extern "C" fn(Handle, c_int) -> c_int;
pub(super) const USER: c_int = 2;
pub(super) const TTY: c_int = 3;
pub(super) const RHOST: c_int = 4;
pub(super) const DISALLOW_NULL_AUTHTOK: c_int = 1;
pub(super) const ESTABLISH_CRED: c_int = 2;
pub(super) const DELETE_CRED: c_int = 4;

#[repr(C)]
pub(super) struct Message {
    pub style: c_int,
    pub text: *const c_char,
}

#[repr(C)]
pub(super) struct Response {
    pub text: *mut c_char,
    pub code: c_int,
}

#[repr(C)]
pub(super) struct Conversation {
    pub converse: unsafe extern "C" fn(
        c_int,
        *const *const Message,
        *mut *mut Response,
        *mut c_void,
    ) -> c_int,
    pub data: *mut c_void,
}

pub(super) struct Api {
    pub start: unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *const Conversation,
        *mut Handle,
    ) -> c_int,
    #[cfg(test)]
    pub start_confdir: unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *const Conversation,
        *const c_char,
        *mut Handle,
    ) -> c_int,
    pub end: Action,
    pub authenticate: Action,
    pub account: Action,
    pub setcred: Action,
    pub open: Action,
    pub close: Action,
    pub set_item: unsafe extern "C" fn(Handle, c_int, *const c_void) -> c_int,
    pub get_item: unsafe extern "C" fn(Handle, c_int, *mut *const c_void) -> c_int,
    pub getenvlist: unsafe extern "C" fn(Handle) -> *mut *mut c_char,
    _lib: Library,
}

pub(super) fn path() -> &'static str {
    option_env!("OXSSH_LIBPAM_PATH")
        .filter(|p| p.starts_with('/'))
        .unwrap_or("libpam.so.0")
}

impl Api {
    pub fn load() -> Result<Self> {
        let unavailable =
            |_| OxError::Config("Linux-PAM library or required symbol unavailable".into());
        // SAFETY: the target is the system PAM soname or an absolute path
        // pinned at build time. The declared signatures match the Linux ABI.
        // Function pointers are used exclusively while _lib is alive.
        unsafe {
            let lib = Library::new(path()).map_err(unavailable)?;
            Ok(Self {
                start: *lib.get(c"pam_start").map_err(unavailable)?,
                #[cfg(test)]
                start_confdir: *lib.get(c"pam_start_confdir").map_err(unavailable)?,
                end: *lib.get(c"pam_end").map_err(unavailable)?,
                authenticate: *lib.get(c"pam_authenticate").map_err(unavailable)?,
                account: *lib.get(c"pam_acct_mgmt").map_err(unavailable)?,
                setcred: *lib.get(c"pam_setcred").map_err(unavailable)?,
                open: *lib.get(c"pam_open_session").map_err(unavailable)?,
                close: *lib.get(c"pam_close_session").map_err(unavailable)?,
                set_item: *lib.get(c"pam_set_item").map_err(unavailable)?,
                get_item: *lib.get(c"pam_get_item").map_err(unavailable)?,
                getenvlist: *lib.get(c"pam_getenvlist").map_err(unavailable)?,
                _lib: lib,
            })
        }
    }
}
