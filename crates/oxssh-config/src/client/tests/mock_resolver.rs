use super::*;

impl HostnameResolver for MockResolver {
    fn resolves(&self, hostname: &str) -> bool {
        self.known.contains(hostname)
    }
}
