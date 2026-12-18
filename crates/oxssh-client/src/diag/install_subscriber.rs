use super::*;

impl io::Write for DiagBufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for DiagBufferWriter {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(&self.buf);
        write_diag_line(None, &text);
    }
}

pub(super) fn try_install_subscriber() {
    let explicit_rust_log = std::env::var("RUST_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| EnvFilter::try_new(s).ok());

    EXPLICIT_RUST_LOG.store(explicit_rust_log.is_some(), Ordering::Release);

    let rust_log_layer = explicit_rust_log.map(|env_filter| {
        // Never duplicate explicit `oxssh_diag::*` lines or `oxssh_*` events already handled by OpenSshDiagLayer.
        let dedup_filter = tracing_subscriber::filter::filter_fn(|meta| {
            !meta.target().starts_with("oxssh_diag::")
                && !should_emit_live_tracing_event(meta.target(), *meta.level())
        });
        tracing_subscriber::fmt::layer()
            .with_writer(DiagMakeWriter)
            .with_ansi(false)
            .with_target(true)
            .with_filter(dedup_filter)
            .with_filter(env_filter)
    });

    let _ = tracing_subscriber::registry()
        .with(OpenSshDiagLayer)
        .with(rust_log_layer)
        .try_init();
}
