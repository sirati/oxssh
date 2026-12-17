//! Authenticate the user through the kernel's pipe access check and the
//! connected handle's owner. A PID lookup would race process exit and reuse.
#![allow(unsafe_code)]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{GENERIC_ALL, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    ACL_REVISION, AddAccessAllowedAce, EqualSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SetSecurityDescriptorDacl,
    SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
};
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// TOKEN_USER contains a pointer into its own output buffer. Keep the aligned
// allocation stationary until the caller has finished using the SID.
fn with_user_sid<T>(use_sid: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    let mut raw = null_mut();
    // SAFETY: the process pseudo-handle is valid and raw is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned a new handle owned by this scope.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    const BYTES: usize = size_of::<TOKEN_USER>() + SECURITY_MAX_SID_SIZE as usize;
    let mut buffer = [0usize; BYTES.div_ceil(size_of::<usize>())];
    let mut len = 0;
    // SAFETY: buffer is pointer-aligned and at least BYTES long. On success
    // TokenUser initializes the structure and SID in this live allocation.
    unsafe {
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            BYTES as u32,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        use_sid((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

pub(super) fn create(path: &Path, first: bool) -> io::Result<NamedPipeServer> {
    with_user_sid(|sid| {
        // Space for an ACL header, one ACCESS_ALLOWED_ACE and the largest SID.
        let mut storage = [0u32; 32];
        let acl = storage.as_mut_ptr().cast();
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let sd = (&raw mut descriptor).cast();
        // SAFETY: the aligned ACL, absolute descriptor and token SID remain
        // live through synchronous CreateNamedPipeW. No pointers are retained.
        unsafe {
            if InitializeAcl(acl, size_of_val(&storage) as u32, ACL_REVISION) == 0
                || AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid) == 0
                || InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) == 0
                || SetSecurityDescriptorOwner(sd, sid, 0) == 0
                || SetSecurityDescriptorDacl(sd, 1, acl, 0) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut attrs = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(path, (&raw mut attrs).cast())
        }
    })
}

pub(super) fn verify_owner(client: &NamedPipeClient, allow_system: bool) -> io::Result<()> {
    with_user_sid(|sid| {
        let mut owner = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: the handle stays open. GetSecurityInfo returns an owner
        // borrowed from the descriptor, which we release after comparison.
        let matches = unsafe {
            let code = GetSecurityInfo(
                client.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            );
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let matches = !owner.is_null()
                && (EqualSid(owner, sid) != 0
                    || (allow_system && IsWellKnownSid(owner, WinLocalSystemSid) != 0));
            LocalFree(descriptor);
            matches
        };
        if !matches {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected named pipe owner",
            ));
        }
        Ok(())
    })
}
