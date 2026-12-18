use super::*;

impl MuxBackend for mpsc::Sender<BackendCmd> {
    fn open_session(
        &self,
        params: SessionOpenParams,
    ) -> impl Future<Output = Result<BackendSessionIo>> + Send {
        let tx = self.clone();
        async move { ask(&tx, |reply| BackendCmd::OpenSession { params, reply }).await? }
    }

    fn add_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<String>> + Send {
        let tx = self.clone();
        async move { ask(&tx, |reply| BackendCmd::AddForward { id, spec, reply }).await? }
    }

    fn cancel_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<()>> + Send {
        let tx = self.clone();
        async move { ask(&tx, |reply| BackendCmd::CancelForward { id, spec, reply }).await? }
    }

    fn shutdown(&self) -> impl Future<Output = ()> + Send {
        let tx = self.clone();
        async move {
            let _ = tx.send(BackendCmd::Shutdown).await;
        }
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        let tx = self.clone();
        async move {
            tx.closed().await;
        }
    }
}
