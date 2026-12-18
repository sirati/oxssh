# OxSSH's russh dependency

Imported from the Apache-2.0 licensed [russh 0.66.1](https://crates.io/crates/russh/0.66.1)
archive, SHA-256 `05a1adeb032888903134d04e957178e8a961aa1978d9d964133712097e339563`,
upstream commit `047b5ae8b3dfa49fa1d5dd4d01bf32c5aef8c57d`.
The original Rust sources, whitespace-normalized readme and normalized manifest are retained.
Standalone examples, benches and integration fixtures are omitted. The
package name is distinct to prevent registry builds from losing local changes.

OxSSH needs verified security-key signatures in the authentication handler,
independent host key and user signature announcements, and independent
certificate and raw host-key allowlists. These semantic changes are tracked
separately from this import. Keep the upstream verification code in place
and remove the fork when equivalent public hooks are available upstream.

The workspace's module length convention applies to first-party code.
Track upstream advisories manually in addition to Cargo audit, since this
dependency uses a distinct package name.
