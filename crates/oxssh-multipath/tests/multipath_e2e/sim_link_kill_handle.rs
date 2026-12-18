use super::*;

impl SimLinkKillHandle {
    /// Immediately sever the simulated physical link, destroying all frames currently in
    /// flight inside its propagation pipeline and closing both channel endpoints.
    pub(super) fn kill(&self) {
        let _ = self.kill_tx.send(true);
    }
}
