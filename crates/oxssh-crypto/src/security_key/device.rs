//! Adapter from Mozilla's synchronous USB service to a cancellable Tokio future.
//! A dropped future closes the request channel, including during PIN entry.
use super::{OxError, PinCallback, Result};
use authenticator::{
    Assertion, Pin, StatusPinUv, StatusUpdate,
    authenticatorservice::{AuthenticatorService, SignArgs},
    statecallback::StateCallback,
};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc as channel};
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_millis(25);
const TIMEOUT: Duration = Duration::from_secs(120);
// One device selector at a time, even during concurrent SSH2 and QUIC dials.
// The permit stays in the worker until cancellation completes.
static ACCESS: Semaphore = Semaphore::const_new(1);

struct Prompt {
    retries: Option<u8>,
    submit: mpsc::SyncSender<Zeroizing<String>>,
}

fn cancelled() -> OxError {
    OxError::AuthFailed("security key operation cancelled".into())
}

fn ask_pin(
    prompts: &channel::Sender<Prompt>,
    retries: Option<u8>,
    sender: mpsc::Sender<Pin>,
    deadline: Instant,
) -> Result<()> {
    if retries == Some(0) {
        return Err(OxError::AuthFailed("security key PIN locked".into()));
    }
    let (submit, reply) = mpsc::sync_channel(1);
    prompts
        .try_send(Prompt { retries, submit })
        .map_err(|_| cancelled())?;
    while Instant::now() < deadline && !prompts.is_closed() {
        match reply.recv_timeout(POLL) {
            Ok(pin) => {
                if pin.is_empty() || pin.len() > 63 || pin.contains('\0') || prompts.is_closed() {
                    return Err(cancelled());
                }
                return sender.send(Pin::new(pin.as_str())).map_err(|_| cancelled());
            }
            Err(RecvTimeoutError::Disconnected) => return Err(cancelled()),
            Err(RecvTimeoutError::Timeout) => continue,
        }
    }
    Err(cancelled())
}

fn poll(
    prompts: channel::Sender<Prompt>,
    events: mpsc::Receiver<StatusUpdate>,
    result: mpsc::Receiver<authenticator::Result<authenticator::SignResult>>,
    deadline: Instant,
) -> Result<Assertion> {
    let mut requests = 0;
    while !prompts.is_closed() && Instant::now() < deadline {
        match result.try_recv() {
            Ok(Ok(reply)) => return Ok(reply.assertion),
            Ok(Err(_)) => return Err(OxError::AuthFailed("security key refused to sign".into())),
            Err(mpsc::TryRecvError::Disconnected) => return Err(cancelled()),
            Err(mpsc::TryRecvError::Empty) => (),
        }
        let status = match events.recv_timeout(POLL) {
            Ok(status) => status,
            Err(RecvTimeoutError::Timeout) => continue,
            // The final transport status sender may close just before the
            // callback fires. Wait for the result without a hot loop.
            Err(RecvTimeoutError::Disconnected) => {
                std::thread::sleep(POLL);
                continue;
            }
        };
        match status {
            StatusUpdate::PresenceRequired | StatusUpdate::SelectDeviceNotice => {
                tracing::info!("Touch the security key to continue");
            }
            StatusUpdate::PinUvError(StatusPinUv::InvalidUv(_)) => {
                tracing::warn!("Security key user verification failed");
            }
            StatusUpdate::PinUvError(error) => {
                requests += 1;
                if requests > 3 {
                    return Err(cancelled());
                }
                match error {
                    StatusPinUv::PinRequired(sender) => ask_pin(&prompts, None, sender, deadline)?,
                    StatusPinUv::InvalidPin(sender, retries) => {
                        tracing::warn!(?retries, "Security key rejected PIN");
                        ask_pin(&prompts, retries, sender, deadline)?;
                    }
                    _ => {
                        return Err(OxError::AuthFailed(
                            "security key PIN or verification unavailable".into(),
                        ));
                    }
                }
            }
            // One OpenSSH handle must select one credential. Never ask the
            // user to choose a different account or mutate the device.
            _ => return Err(cancelled()),
        }
    }
    Err(cancelled())
}

fn transact(args: SignArgs, prompts: channel::Sender<Prompt>) -> Result<Assertion> {
    if prompts.is_closed() {
        return Err(cancelled());
    }
    let unavailable = |_| OxError::AuthFailed("USB security key service unavailable".into());
    let mut usb = AuthenticatorService::new().map_err(unavailable)?;
    usb.add_u2f_usb_hid_platform_transports();
    let (status, events) = mpsc::channel();
    let (finish, result) = mpsc::channel();
    let callback = StateCallback::new(Box::new(move |r| {
        let _ = finish.send(r);
    }));
    let deadline = Instant::now() + TIMEOUT;
    usb.sign(TIMEOUT.as_millis() as u64, args, status, callback)
        .map_err(unavailable)?;
    let ret = poll(prompts, events, result, deadline);
    // poll drops outstanding PIN senders before cancelling the worker.
    let _ = usb.cancel();
    ret
}

async fn drive_worker<F>(
    pin: Option<PinCallback>,
    timeout: Duration,
    worker: F,
) -> Result<Assertion>
where
    F: FnOnce(channel::Sender<Prompt>) -> Result<Assertion> + Send + 'static,
{
    tokio::time::timeout(timeout, async {
        let permit = ACCESS.acquire().await.map_err(|_| cancelled())?;
        let (tx, mut rx) = channel::channel::<Prompt>(1);
        let mut job = tokio::task::spawn_blocking(move || {
            let _guard = permit;
            worker(tx)
        });
        loop {
            tokio::select! {
                result = &mut job => return result.map_err(|_| cancelled())?,
                Some(prompt) = rx.recv() => {
                    let callback = pin.as_ref().ok_or_else(cancelled)?;
                    let answer = tokio::select! {
                        result = &mut job => return result.map_err(|_| cancelled())?,
                        value = callback(prompt.retries) => value.ok_or_else(cancelled)?,
                    };
                    prompt.submit.send(answer).map_err(|_| cancelled())?;
                }
            }
        }
    })
    .await
    .map_err(|_| OxError::Timeout("security key operation timed out".into()))?
}

pub(super) async fn assertion(args: SignArgs, pin: Option<PinCallback>) -> Result<Assertion> {
    // Mozilla authenticator 0.5 logs raw CTAP frames and PIN-hash material at
    // verbose levels. Refuse to start if a host application enabled them.
    if log::log_enabled!(target:"authenticator::ctap2", log::Level::Debug)
        || log::log_enabled!(target:"authenticator::ctap2::commands::get_assertion", log::Level::Debug)
        || log::log_enabled!(target:"authenticator::ctap2::commands::client_pin", log::Level::Trace)
        || log::log_enabled!(target:"authenticator::transport::hid", log::Level::Trace)
    {
        return Err(OxError::Config(
            "disable verbose authenticator logging before using a security key".into(),
        ));
    }
    drive_worker(pin, TIMEOUT, move |tx| transact(args, tx)).await
}

#[cfg(test)]
mod tests;
