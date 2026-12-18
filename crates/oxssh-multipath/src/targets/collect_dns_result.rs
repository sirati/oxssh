use super::*;

pub(super) fn collect_dns_result(
    joined: Option<std::result::Result<DnsLookupTaskOutput, tokio::task::JoinError>>,
    family_filter: AddressFamilyFilter,
    resolved: &mut Vec<ResolvedTarget>,
    failed_targets: &mut Vec<TargetResolutionFailure>,
) {
    let Some(res) = joined else {
        return;
    };
    match res {
        Ok((spec_index, host, Ok(addrs))) => {
            let mut matched_any = false;
            for addr in addrs {
                let family = AddrFamily::from_socket_addr(addr);
                if family_filter.allows(family) {
                    matched_any = true;
                    resolved.push(ResolvedTarget {
                        spec_index,
                        host: host.clone(),
                        addr,
                        family,
                    });
                }
            }
            if !matched_any {
                failed_targets.push(TargetResolutionFailure {
                    spec_index,
                    host,
                    reason: format!("no DNS records matched filter {family_filter:?}"),
                });
            }
        }
        Ok((spec_index, host, Err(err))) => {
            warn!(spec_index, %host, error = %err, "target DNS resolution failed; continuing with siblings");
            failed_targets.push(TargetResolutionFailure {
                spec_index,
                host,
                reason: err.to_string(),
            });
        }
        Err(join_err) => {
            warn!(error = %join_err, "DNS resolution worker failed");
        }
    }
}

/// Convenience free function delegating to [`DialPlan::resolve_all_targets`].
pub async fn resolve_all_targets(
    targets: &[TargetSpec],
    default_port: u16,
    family_filter: AddressFamilyFilter,
) -> Result<Vec<ResolvedTarget>> {
    DialPlan::resolve_all_targets(targets, default_port, family_filter).await
}
