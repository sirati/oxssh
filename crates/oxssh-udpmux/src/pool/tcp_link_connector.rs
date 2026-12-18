use super::*;

/// Abstract factory for establishing one parallel mux link slot (e.g. plain TCP
/// or an in-process SSH2 `direct-tcpip` channel).
pub trait LinkConnector: Send + Sync + 'static {
    fn connect_slot(
        &self,
        slot_idx: usize,
    ) -> impl Future<Output = Result<(BoxRead, BoxWrite)>> + Send;
}

impl std::fmt::Debug for TcpLinkConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpLinkConnector")
            .field("remote", &self.remote)
            .field("total_slots", &self.total_slots)
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

impl TcpLinkConnector {
    pub fn new(
        remote: SocketAddr,
        session_token: [u8; SESSION_TOKEN_LEN],
        total_slots: u16,
    ) -> Self {
        Self {
            remote,
            session_token,
            total_slots,
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
}

impl LinkConnector for TcpLinkConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let mut stream =
            tokio::time::timeout(self.connect_timeout, TcpStream::connect(self.remote))
                .await
                .map_err(|_| {
                    OxError::Timeout(format!(
                        "TCP connect timeout for slot {slot_idx} to {}",
                        self.remote
                    ))
                })??;
        let _ = stream.set_nodelay(true);
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut stream, &hello).await?;
        let (rd, wr) = stream.into_split();
        Ok((Box::new(rd), Box::new(wr)))
    }
}

/// Tuning parameters for per-slot link reconnect supervisors.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Initial reconnect delay after failure or disconnect (default: 200ms).
    pub backoff_min: Duration,
    /// Upper cap on exponential reconnect backoff (default: 5s).
    pub backoff_max: Duration,
    /// Duration a link must stay up before resetting backoff to `backoff_min`.
    pub stable_reset_after: Duration,
    /// Optional cap on simultaneous in-flight handshakes (useful to stay under
    /// remote `sshd` `MaxStartups` limits).
    pub max_concurrent_connects: Option<usize>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            backoff_min: DEFAULT_SUPERVISOR_BACKOFF_MIN,
            backoff_max: DEFAULT_SUPERVISOR_BACKOFF_MAX,
            stable_reset_after: DEFAULT_STABLE_RESET_AFTER,
            max_concurrent_connects: None,
        }
    }
}
