use super::*;

impl PrivsepParentServer {
    /// Serve framed [`PrivsepRequest`] messages from `reader` and write responses to `writer`
    /// until the child closes the IPC pipe. Zero locks!
    pub async fn serve<R, W>(
        mut reader: R,
        mut writer: W,
        authority: PrivsepAuthHandle,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out_tx, mut out_rx) = mpsc::channel::<PrivsepFrame<PrivsepResponse>>(256);

        let writer_task = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if write_framed(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        });

        let grants = exec_grants::registry();
        let broker = broker::Broker::new();
        let capacity = Arc::new(tokio::sync::Semaphore::new(64));
        while let Some(frame) = read_framed::<_, PrivsepFrame<PrivsepRequest>>(&mut reader).await? {
            let permit = capacity
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| OxError::Protocol("privsep server stopped".into()))?;
            let grants = grants.clone();
            let broker = broker.clone();
            let auth = authority.clone();
            let tx = out_tx.clone();
            let request_id = frame.request_id;
            tokio::spawn(async move {
                let _permit = permit;
                let resp = match broker.dispatch(&auth, &grants, frame.payload).await {
                    Ok(ok) => ok,
                    Err(err) => {
                        let (kind, message) = ox_err_to_privsep(&err);
                        PrivsepResponse::Error { kind, message }
                    }
                };
                let _ = tx
                    .send(PrivsepFrame {
                        request_id,
                        payload: resp,
                    })
                    .await;
            });
        }

        drop(out_tx);
        let _ = writer_task.await;
        Ok(())
    }
}
