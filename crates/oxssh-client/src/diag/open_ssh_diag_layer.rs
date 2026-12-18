use super::*;

impl<S: Subscriber> Layer<S> for OpenSshDiagLayer {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if is_oxssh_target(metadata.target()) {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        should_emit_live_tracing_event(metadata.target(), *metadata.level())
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if !should_emit_live_tracing_event(meta.target(), *meta.level()) {
            return;
        }
        let mut visitor = EventFieldVisitor::default();
        event.record(&mut visitor);
        let rendered = visitor.render();
        if rendered.is_empty() {
            return;
        }
        let prefix = tracing_event_prefix(meta.target(), *meta.level());
        let is_explicit_diag =
            matches!(meta.target(), TARGET_DEBUG1 | TARGET_DEBUG2 | TARGET_DEBUG3);
        if is_explicit_diag || matches!(*meta.level(), Level::ERROR | Level::WARN) {
            write_diag_line(Some(prefix), &rendered);
        } else {
            let line = format!("{}: {rendered}", meta.target());
            write_diag_line(Some(prefix), &line);
        }
    }
}
