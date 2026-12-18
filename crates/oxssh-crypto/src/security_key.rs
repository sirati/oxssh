//! OpenSSH FIDO credential-handle signing. The signing key stays on the device.
use oxssh_core::{OxError, Result};
use ssh_key::{PrivateKey, Signature};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Prompt for a PIN locally. A retry count may be supplied by the authenticator.
/// Return None to cancel. No prompt is made when the callback is absent.
pub type PinCallback = Arc<
    dyn Fn(Option<u8>) -> Pin<Box<dyn Future<Output = Option<Zeroizing<String>>> + Send>>
        + Send
        + Sync,
>;

/// Whether a decrypted OpenSSH identity is backed by a FIDO credential handle.
pub fn is_security_key(key: &PrivateKey) -> bool {
    key.key_data().is_sk_ed25519() || key.key_data().is_sk_ecdsa_p256()
}

/// Return a verified SSH wire signature over the exact SSH message provided.
/// Dropping the future cancels the device operation and any outstanding PIN prompt.
pub async fn sign(key: &PrivateKey, message: &[u8], pin: Option<PinCallback>) -> Result<Signature> {
    #[cfg(all(
        feature = "hardware-key",
        any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows",
            target_os = "freebsd"
        )
    ))]
    {
        let credential = credential::Credential::from_key(key)?;
        let assertion = device::assertion(credential.request(message), pin).await?;
        credential.finish(message, assertion)
    }
    #[cfg(not(all(
        feature = "hardware-key",
        any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows",
            target_os = "freebsd"
        )
    )))]
    {
        let _ = (key, message, pin);
        Err(OxError::Unsupported(
            "direct hardware signing requires hardware-key and a supported HID platform".into(),
        ))
    }
}

#[cfg(all(
    feature = "hardware-key",
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd"
    )
))]
mod credential;
#[cfg(all(
    feature = "hardware-key",
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd"
    )
))]
mod device;
