use super::*;

impl DialPlan {
    /// Construct a `DialPlan` directly from pre-resolved targets (applies family filter + dual-stack interleaving).
    pub fn from_resolved(
        resolved: Vec<ResolvedTarget>,
        family_filter: AddressFamilyFilter,
    ) -> Self {
        let filtered: Vec<ResolvedTarget> = resolved
            .into_iter()
            .filter(|t| family_filter.allows(t.family))
            .collect();
        Self {
            targets: interleave_dual_stack(filtered),
            family_filter,
            failed_targets: Vec::new(),
        }
    }

    /// Resolve ALL target specifications in parallel across IPv4 and IPv6 using bounded
    /// concurrency and a per-target DNS timeout, returning deduplicated dual-stack interleaved targets.
    pub async fn resolve_all_targets(
        targets: &[TargetSpec],
        default_port: u16,
        family_filter: AddressFamilyFilter,
    ) -> Result<Vec<ResolvedTarget>> {
        let plan = Self::resolve_with_options(
            targets,
            default_port,
            family_filter,
            DEFAULT_DNS_TIMEOUT,
            DEFAULT_MAX_DNS_CONCURRENCY,
        )
        .await?;
        Ok(plan.targets)
    }

    /// Resolve ALL targets in parallel with explicit per-target DNS timeout and concurrency cap.
    pub async fn resolve_with_options(
        targets: &[TargetSpec],
        default_port: u16,
        family_filter: AddressFamilyFilter,
        per_target_timeout: Duration,
        max_concurrency: usize,
    ) -> Result<Self> {
        if targets.is_empty() {
            return Err(OxError::Config(
                "cannot build DialPlan from empty target list".into(),
            ));
        }

        let concurrency = max_concurrency.max(1);
        let mut resolved = Vec::new();
        let mut failed_targets = Vec::new();
        let mut dns_tasks: JoinSet<(usize, String, Result<Vec<SocketAddr>>)> = JoinSet::new();

        for (spec_index, spec) in targets.iter().enumerate() {
            let port = spec.effective_port(default_port);
            if port == 0 {
                failed_targets.push(TargetResolutionFailure {
                    spec_index,
                    host: spec.host.clone(),
                    reason: "resolved port is 0".into(),
                });
                continue;
            }

            // Fast path: IP literal requires zero DNS round trips.
            if let Ok(ip) = spec.host.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, port);
                let family = AddrFamily::from_ip(ip);
                if family_filter.allows(family) {
                    resolved.push(ResolvedTarget {
                        spec_index,
                        host: spec.host.clone(),
                        addr,
                        family,
                    });
                } else {
                    debug!(
                        spec_index,
                        host = %spec.host,
                        %family,
                        ?family_filter,
                        "skipping IP literal excluded by address family filter"
                    );
                }
                continue;
            }

            // Enforce bounded DNS concurrency without any locks by draining a completed task.
            if dns_tasks.len() >= concurrency {
                collect_dns_result(
                    dns_tasks.join_next().await,
                    family_filter,
                    &mut resolved,
                    &mut failed_targets,
                );
            }

            let host = spec.host.clone();
            dns_tasks.spawn(async move {
                let outcome = match tokio::time::timeout(
                    per_target_timeout,
                    tokio::net::lookup_host((host.as_str(), port)),
                )
                .await
                {
                    Ok(Ok(iter)) => Ok(iter.collect::<Vec<SocketAddr>>()),
                    Ok(Err(e)) => Err(OxError::Io(e)),
                    Err(_) => Err(OxError::Timeout(format!(
                        "DNS lookup for '{host}:{port}' timed out after {}ms",
                        per_target_timeout.as_millis()
                    ))),
                };
                (spec_index, host, outcome)
            });
        }

        while let Some(res) = dns_tasks.join_next().await {
            collect_dns_result(Some(res), family_filter, &mut resolved, &mut failed_targets);
        }

        let interleaved = interleave_dual_stack(resolved);
        if interleaved.is_empty() {
            let reasons = failed_targets
                .iter()
                .map(|f| format!("{}: {}", f.host, f.reason))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(OxError::Transport(if reasons.is_empty() {
                format!(
                    "no targets matched address family filter {:?}",
                    family_filter
                )
            } else {
                format!("all target resolutions failed: {reasons}")
            }));
        }

        Ok(Self {
            targets: interleaved,
            family_filter,
            failed_targets,
        })
    }

    pub fn targets(&self) -> &[ResolvedTarget] {
        &self.targets
    }

    pub fn has_v4(&self) -> bool {
        self.targets.iter().any(|t| t.family == AddrFamily::V4)
    }

    pub fn has_v6(&self) -> bool {
        self.targets.iter().any(|t| t.family == AddrFamily::V6)
    }

    pub fn is_dual_stack(&self) -> bool {
        self.has_v4() && self.has_v6()
    }

    /// Dial ALL resolved IPv4 and IPv6 targets simultaneously (bounded by `max_concurrent`),
    /// streaming each completed path over an `mpsc::Receiver` as soon as it responds.
    ///
    /// Sibling dial attempts are NOT cancelled when the first path connects so every
    /// healthy responding path can join the same multipath group.
    pub fn dial_parallel_stream<T, F, Fut>(
        &self,
        max_concurrent: usize,
        per_attempt_timeout: Duration,
        dial_fn: F,
    ) -> mpsc::Receiver<(ResolvedTarget, Result<T>)>
    where
        T: Send + 'static,
        F: Fn(ResolvedTarget) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        let targets = self.targets.clone();
        let cap = targets.len().clamp(1, 256);
        let (tx, rx) = mpsc::channel(cap);
        let concurrency = max_concurrent.max(1);

        tokio::spawn(async move {
            let mut join_set: JoinSet<(ResolvedTarget, Result<T>)> = JoinSet::new();
            let mut idx = 0usize;

            while idx < targets.len() || !join_set.is_empty() {
                while idx < targets.len() && join_set.len() < concurrency {
                    let target = targets[idx].clone();
                    idx += 1;
                    let fut = dial_fn(target.clone());
                    join_set.spawn(async move {
                        let outcome = match tokio::time::timeout(per_attempt_timeout, fut).await {
                            Ok(res) => res,
                            Err(_) => Err(OxError::Timeout(format!(
                                "dial to {} ({}) timed out after {}ms",
                                target.addr,
                                target.host,
                                per_attempt_timeout.as_millis()
                            ))),
                        };
                        (target, outcome)
                    });
                }

                if let Some(joined) = join_set.join_next().await {
                    match joined {
                        Ok(item) => {
                            if tx.send(item).await.is_err() {
                                join_set.abort_all();
                                return;
                            }
                        }
                        Err(join_err) => {
                            warn!(error = %join_err, "parallel dial worker panicked or cancelled");
                        }
                    }
                }
            }
        });

        rx
    }

    /// Dial ALL targets concurrently and collect every `(ResolvedTarget, Result<T>)` outcome.
    pub async fn dial_parallel_all<T, F, Fut>(
        &self,
        max_concurrent: usize,
        per_attempt_timeout: Duration,
        dial_fn: F,
    ) -> Vec<(ResolvedTarget, Result<T>)>
    where
        T: Send + 'static,
        F: Fn(ResolvedTarget) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        let mut rx = self.dial_parallel_stream(max_concurrent, per_attempt_timeout, dial_fn);
        let mut results = Vec::with_capacity(self.targets.len());
        while let Some(item) = rx.recv().await {
            results.push(item);
        }
        results
    }
}
