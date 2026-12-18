use super::*;

impl BulkSidecarServerHandle {
    pub(crate) async fn new(
        conn: Connection,
        kind: quinn_bulk::PathKind,
        cc_bridge: Option<Arc<quinn_bulk::CcTelemetryBridge>>,
        secret: Option<[u8; 32]>,
        registry: &RelayRegistry,
    ) -> Result<Self> {
        let leg = match secret {
            Some(s) => Some(registry.register(s).await?),
            None => None,
        };
        Ok(Self {
            conn,
            kind,
            cc_bridge,
            leg,
        })
    }
    pub fn cc_telemetry(&self) -> Option<&Arc<quinn_bulk::CcTelemetryBridge>> {
        self.cc_bridge.as_ref()
    }
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
    pub fn driver(&self, config: BulkConfig) -> BulkSidecarDriver {
        Self::multipath_driver(vec![self.clone()], config)
    }
    pub fn multipath_driver(handles: Vec<Self>, config: BulkConfig) -> BulkSidecarDriver {
        let leg = handles
            .first()
            .and_then(|h| h.leg.as_ref()?.borrow().clone());
        let kinds = handles.iter().map(|h| h.kind).collect();
        let bridges = handles.iter().map(|h| h.cc_bridge.clone()).collect();
        let driver = BulkSidecarDriver::new(handles.into_iter().map(|h| h.conn).collect(), config)
            .expect("primary bulk connection required")
            .with_path_kinds(kinds)
            .with_cc_bridges(bridges);
        if let Some(leg) = leg {
            driver.with_custody_leg(leg)
        } else {
            driver
        }
    }
}
