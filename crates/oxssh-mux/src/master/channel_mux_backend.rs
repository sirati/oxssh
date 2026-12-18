use super::*;

impl ChannelMuxBackend {
    pub fn new(tx: mpsc::Sender<BackendCmd>) -> Self {
        Self { tx }
    }

    pub fn channel(buffer: usize) -> (Self, mpsc::Receiver<BackendCmd>) {
        let (tx, rx) = mpsc::channel(buffer);
        (Self { tx }, rx)
    }

    pub fn sender(&self) -> &mpsc::Sender<BackendCmd> {
        &self.tx
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

impl MuxBackend for ChannelMuxBackend {
    fn open_session(
        &self,
        params: SessionOpenParams,
    ) -> impl Future<Output = Result<BackendSessionIo>> + Send {
        let tx = self.tx.clone();
        async move { ask(&tx, |reply| BackendCmd::OpenSession { params, reply }).await? }
    }

    fn add_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<String>> + Send {
        let tx = self.tx.clone();
        async move { ask(&tx, |reply| BackendCmd::AddForward { id, spec, reply }).await? }
    }

    fn cancel_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<()>> + Send {
        let tx = self.tx.clone();
        async move { ask(&tx, |reply| BackendCmd::CancelForward { id, spec, reply }).await? }
    }

    fn shutdown(&self) -> impl Future<Output = ()> + Send {
        let tx = self.tx.clone();
        async move {
            let _ = tx.send(BackendCmd::Shutdown).await;
        }
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        let tx = self.tx.clone();
        async move {
            tx.closed().await;
        }
    }
}
