use super::*;

impl Default for RichIpcConfig {
    fn default() -> Self {
        Self::client()
    }
}

impl RichIpcConfig {
    /// Default configuration for the local App (client) side: enforces TX `CREDIT`.
    pub fn client() -> Self {
        Self {
            enforce_tx_credit: true,
            initial_tx_credit: 0,
            max_tx_credit: 0,
            cmd_queue_capacity: 128,
            inbound_queue_capacity: 256,
        }
    }

    /// Default configuration for the Mode 1 `oxssh` (server) side: grants `CREDIT`
    /// and receives `StreamData`/`ObjData`/`Splice` records.
    pub fn server() -> Self {
        Self {
            enforce_tx_credit: false,
            initial_tx_credit: 0,
            max_tx_credit: 0,
            cmd_queue_capacity: 128,
            inbound_queue_capacity: 256,
        }
    }

    /// Default configuration for Mode 2 `oxsshd` delivering `ObjData` to a remote App
    /// gated by remote `CREDIT`.
    pub fn deliver_server() -> Self {
        Self {
            enforce_tx_credit: true,
            initial_tx_credit: 0,
            max_tx_credit: 0,
            cmd_queue_capacity: 128,
            inbound_queue_capacity: 256,
        }
    }
}
