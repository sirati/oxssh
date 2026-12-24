use super::*;

const MAX_ACCOUNT_SYNC_ITERS: usize = 8;

/// Ensure `registry` is not left stuck on `expected_stale_id` by syncing it to the latest
/// `account_rx` transport. Re-checks `account_rx.has_changed()` in a bounded loop after each
/// `registry.replace_transport(...).await` so back-to-back shell publishes (`S1 -> S2`) arriving
/// while `ForwardRegistryActor` is busy cannot leave `registry` regressed on stale `S1`.
pub(crate) async fn sync_registry_from_account(
    expected_stale_id: usize,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
    log_msg: &'static str,
) -> Option<usize> {
    let target = account_rx.borrow_and_update().clone();
    sync_registry_from_account_with_initial(expected_stale_id, target, account_rx, registry, log_msg).await
}

async fn sync_registry_from_account_with_initial(
    mut expected_stale_id: usize,
    mut target: ClientTransport,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
    log_msg: &'static str,
) -> Option<usize> {
    let mut last_installed_id = None;
    for iter in 0..MAX_ACCOUNT_SYNC_ITERS {
        let target_id = target.as_ox_quic().map(|c| c.connection().stable_id());
        if target_id == Some(expected_stale_id) {
            break;
        }
        let registry_still_stale = registry
            .current_ox_quic()
            .is_some_and(|c| c.connection().stable_id() == expected_stale_id);
        if !registry_still_stale {
            last_installed_id = None;
            break;
        }
        if let Err(e) = registry.replace_transport(target).await {
            warn!(error = %e, "{log_msg}");
        }
        last_installed_id = target_id;
        if !account_rx.has_changed().unwrap_or(false) || iter + 1 == MAX_ACCOUNT_SYNC_ITERS {
            break;
        }
        let Some(installed_id) = target_id else {
            break;
        };
        expected_stale_id = installed_id;
        target = account_rx.borrow_and_update().clone();
    }
    last_installed_id
}

pub(crate) async fn retire_superseded_independent(
    old_client: &OxQuicClient,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
) -> Option<usize> {
    let old_id = old_client.connection().stable_id();
    let target = account_rx.borrow_and_update().clone();
    let replaced_different = target
        .as_ox_quic()
        .is_none_or(|c| c.connection().stable_id() != old_id);
    let mut last_installed_id = None;
    if replaced_different {
        last_installed_id = sync_registry_from_account_with_initial(
            old_id, target, account_rx, registry,
            "forwarding transport replace after adopting account link failed",
        ).await;
        let still_different = account_rx
            .borrow()
            .as_ox_quic()
            .is_none_or(|c| c.connection().stable_id() != old_id);
        if still_different {
            old_client.close();
        }
    }
    last_installed_id
}

pub(crate) async fn adopt_account_transport(
    independent_client: &mut Option<OxQuicClient>,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
    netmon_stop: &mut Option<watch::Sender<bool>>,
    last_restored_id: &mut Option<usize>,
) {
    if let Some(tx) = netmon_stop.take() {
        let _ = tx.send(true);
    }
    if let Some(indep) = independent_client.as_ref().cloned() {
        *last_restored_id = retire_superseded_independent(&indep, account_rx, registry).await;
        *independent_client = None;
    } else if let Some(prev_id) = last_restored_id.take() {
        *last_restored_id = sync_registry_from_account(
            prev_id, account_rx, registry,
            "forwarding transport resync after shell publish failed",
        ).await;
    }
    registry.reconnecting.store(false, Ordering::Release);
}

/// If `supervise` holds an independent forwarding client and `account_rx` changed concurrently
/// (e.g. a shell publish arrived right after `try_publish_replacement` returned `true`), retire
/// that stored independent client against the adopted transport before spawning netmon or waiting.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn reconcile_independent_before_wait(
    independent_client: &mut Option<OxQuicClient>,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
    netmon_stop: &mut Option<watch::Sender<bool>>,
) -> bool {
    let mut ignored = None;
    reconcile_before_wait_tracked(
        independent_client, account_rx, registry, netmon_stop, &mut ignored,
    ).await
}

pub(crate) async fn reconcile_before_wait_tracked(
    independent_client: &mut Option<OxQuicClient>,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
    netmon_stop: &mut Option<watch::Sender<bool>>,
    last_restored_id: &mut Option<usize>,
) -> bool {
    if let Some(indep) = independent_client.as_ref() {
        let current_id = account_rx.borrow().as_ox_quic().map(|c| c.connection().stable_id());
        if account_rx.has_changed().unwrap_or(false)
            || current_id != Some(indep.connection().stable_id())
        {
            adopt_account_transport(
                independent_client, account_rx, registry, netmon_stop, last_restored_id,
            ).await;
            return true;
        }
    }
    if independent_client.is_none()
        && let Some(prev_id) = *last_restored_id
    {
        let current_id = account_rx.borrow().as_ox_quic().map(|c| c.connection().stable_id());
        if account_rx.has_changed().unwrap_or(false) || current_id != Some(prev_id) {
            *last_restored_id = sync_registry_from_account(
                prev_id, account_rx, registry,
                "forwarding transport resync after shell publish failed",
            ).await;
        }
    }
    false
}

/// Close a stored independent client on supervisor shutdown if `account` already moved to a
/// different transport (so `cli.rs` shutdown won't close it).
pub(crate) fn close_superseded_on_shutdown(
    independent_client: &mut Option<OxQuicClient>,
    account: &watch::Sender<ClientTransport>,
) {
    if let Some(indep) = independent_client.take() {
        let same_as_account = account
            .borrow()
            .as_ox_quic()
            .is_some_and(|c| c.connection().stable_id() == indep.connection().stable_id());
        if !same_as_account {
            indep.close();
        }
    }
}

struct CloseIfSuperseded<'a> {
    candidate: Option<OxQuicClient>,
    candidate_id: usize,
    account: &'a watch::Sender<ClientTransport>,
}

impl CloseIfSuperseded<'_> {
    fn disarm(mut self) -> OxQuicClient {
        self.candidate.take().expect("CloseIfSuperseded disarmed twice")
    }
}

impl Drop for CloseIfSuperseded<'_> {
    fn drop(&mut self) {
        if let Some(candidate) = self.candidate.take() {
            let still_active = self
                .account
                .borrow()
                .as_ox_quic()
                .is_some_and(|c| c.connection().stable_id() == self.candidate_id);
            if !still_active {
                candidate.close();
            }
        }
    }
}

/// Atomically publish a newly dialed forwarding transport ONLY if `account` still points to
/// `old_client` and `account_rx` has not observed a concurrent shell transport update.
///
/// If a shell reconnect published a newer transport concurrently, closes `candidate`, retires
/// `old_client` (when `close_old_on_publish` is true), and leaves the active shell transport open.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn try_publish_replacement(
    old_client: &OxQuicClient,
    candidate: OxQuicClient,
    close_old_on_publish: bool,
    account: &watch::Sender<ClientTransport>,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
) -> bool {
    try_publish_replacement_tracked(
        old_client, candidate, close_old_on_publish, account, account_rx, registry,
    ).await.0
}

pub(crate) async fn try_publish_replacement_tracked(
    old_client: &OxQuicClient,
    candidate: OxQuicClient,
    close_old_on_publish: bool,
    account: &watch::Sender<ClientTransport>,
    account_rx: &mut watch::Receiver<ClientTransport>,
    registry: &ForwardRegistryHandle,
) -> (bool, Option<usize>) {
    let expected_id = old_client.connection().stable_id();
    let candidate_id = candidate.connection().stable_id();
    let candidate_t = ClientTransport::OxQuic(candidate.clone());

    let claimed = !account_rx.has_changed().unwrap_or(true)
        && account.send_if_modified(|cur| {
            let same = cur
                .as_ox_quic()
                .is_some_and(|c| c.connection().stable_id() == expected_id);
            if same {
                *cur = candidate_t.clone();
                true
            } else {
                false
            }
        });

    if !claimed {
        candidate.close();
        let last_restored = if close_old_on_publish {
            retire_superseded_independent(old_client, account_rx, registry).await
        } else {
            sync_registry_from_account(
                expected_id, account_rx, registry,
                "forwarding transport sync after shell publish failed",
            ).await
        };
        return (false, last_restored);
    }

    // Advance receiver past our own write so any concurrent shell publish arriving during
    // `registry.replace_transport().await` is caught immediately afterwards.
    let _ = account_rx.borrow_and_update();
    let candidate_guard = CloseIfSuperseded {
        candidate: Some(candidate),
        candidate_id,
        account,
    };
    if let Err(e) = registry.replace_transport(candidate_t).await {
        warn!(error = %e, "forwarding transport replace failed");
    }
    let candidate = candidate_guard.disarm();

    if account_rx.has_changed().unwrap_or(false)
        || account
            .borrow()
            .as_ox_quic()
            .is_none_or(|c| c.connection().stable_id() != candidate_id)
    {
        candidate.close();
        if close_old_on_publish
            && expected_id != candidate_id
            && account
                .borrow()
                .as_ox_quic()
                .is_none_or(|c| c.connection().stable_id() != expected_id)
        {
            old_client.close();
        }
        let last_restored = sync_registry_from_account(
            candidate_id, account_rx, registry,
            "forwarding transport restore after concurrent shell publish failed",
        ).await;
        return (false, last_restored);
    }

    if close_old_on_publish && expected_id != candidate_id {
        old_client.close();
    }
    (true, None)
}
