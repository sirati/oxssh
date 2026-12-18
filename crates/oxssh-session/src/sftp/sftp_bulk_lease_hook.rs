use super::*;

impl SftpBulkLeaseHook {
    pub fn new(tx: mpsc::Sender<SftpBulkLeaseEvent>) -> Self {
        Self { tx }
    }

    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<SftpBulkLeaseEvent>) {
        let (tx, rx) = mpsc::channel(capacity.max(8));
        (Self { tx }, rx)
    }

    pub fn sender(&self) -> &mpsc::Sender<SftpBulkLeaseEvent> {
        &self.tx
    }
}

/// SFTP v3 `ATTRS` structure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileAttrs {
    pub size: Option<u64>,
    pub uid_gid: Option<(u32, u32)>,
    pub permissions: Option<u32>,
    pub atime_mtime: Option<(u32, u32)>,
    pub extended: Vec<(String, Vec<u8>)>,
}
