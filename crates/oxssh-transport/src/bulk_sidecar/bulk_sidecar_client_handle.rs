use super::*;

impl std::fmt::Debug for BulkSidecarClientHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkSidecarClientHandle")
            .field("remote_addr", &self.conn.remote_address())
            .field("server_max_rx_ram_bytes", &self.server_max_rx_ram_bytes)
            .field("server_max_datagram_bytes", &self.server_max_datagram_bytes)
            .finish()
    }
}

impl BulkSidecarClientHandle {
    pub fn has_relay(&self) -> bool {
        self.relay.is_some()
    }

    pub(crate) async fn with_relay(
        mut self,
        route: Option<crate::trusted_relay::Prepared>,
    ) -> Self {
        if let Some(route) = route {
            match route.connect().await {
                Ok(c) => {
                    tracing::debug!("trusted custody relay connected");
                    self.relay = Some(c);
                }
                Err(e) => tracing::debug!(error=%e, "relay unavailable, using E2E sidecar"),
            }
        }
        self
    }

    pub fn new(
        conn: quinn::Connection,
        owned_endpoint: Option<quinn::Endpoint>,
        path_kind: quinn_bulk::PathKind,
        cc_telemetry: Arc<CcTelemetryBridge>,
        server_max_rx_ram_bytes: u64,
        server_max_datagram_bytes: u16,
    ) -> Self {
        Self {
            conn,
            siblings: Vec::new(),
            relay: None,
            _owned_endpoint: owned_endpoint,
            path_kind,
            cc_telemetry,
            server_max_rx_ram_bytes,
            server_max_datagram_bytes,
        }
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    pub fn cc_telemetry(&self) -> &Arc<CcTelemetryBridge> {
        &self.cc_telemetry
    }

    pub fn server_max_rx_ram_bytes(&self) -> u64 {
        self.server_max_rx_ram_bytes
    }

    pub fn server_max_datagram_bytes(&self) -> u16 {
        self.server_max_datagram_bytes
    }

    /// Construct a [`BulkSidecarDriver`] bound to this authenticated sidecar connection.
    pub fn driver(&self, config: BulkConfig) -> BulkSidecarDriver {
        self.multipath_driver(Vec::new(), config)
    }

    /// Number of successfully authenticated bulk paths in this transfer group.
    pub fn path_count(&self) -> usize {
        1 + self.siblings.len()
    }

    /// Construct a multipath [`BulkSidecarDriver`] bonding this primary sidecar with sibling sidecars.
    pub fn multipath_driver(
        &self,
        siblings: Vec<quinn::Connection>,
        config: BulkConfig,
    ) -> BulkSidecarDriver {
        let mut conns = Vec::with_capacity(self.path_count() + siblings.len());
        let mut bridges = Vec::with_capacity(conns.capacity());
        let mut kinds = Vec::with_capacity(conns.capacity());
        for path in std::iter::once(self).chain(&self.siblings) {
            conns.push(path.conn.clone());
            kinds.push(path.path_kind);
            bridges.push(Some(Arc::clone(&path.cc_telemetry)));
        }
        conns.extend(siblings);
        bridges.resize(conns.len(), None);
        kinds.resize(conns.len(), config.path_kind);
        let driver = BulkSidecarDriver::new(conns, config)
            .expect("primary bulk connection is always present")
            .with_path_kinds(kinds)
            .with_cc_bridges(bridges);
        if let Some(leg) = &self.relay {
            driver.with_custody_leg(leg.clone())
        } else {
            driver
        }
    }

    /// Gracefully close the sidecar connection.
    pub fn close(&self) {
        for path in std::iter::once(self).chain(&self.siblings) {
            path.conn.close(0u32.into(), b"bulk sidecar done");
            if let Some(leg) = &path.relay {
                leg.close(0u32.into(), b"relay done");
            }
        }
    }
}
