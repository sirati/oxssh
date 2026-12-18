use super::*;

impl<S: Subscriber> Layer<S> for CountingDiagLayer {
    fn register_callsite(
        &self,
        metadata: &'static Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        <OpenSshDiagLayer as Layer<S>>::register_callsite(&self.inner, metadata)
    }

    fn enabled(&self, metadata: &Metadata<'_>, ctx: Context<'_, S>) -> bool {
        self.inner.enabled(metadata, ctx)
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if self.inner.enabled(event.metadata(), ctx) {
            self.emitted.fetch_add(1, Ordering::SeqCst);
        }
    }
}
