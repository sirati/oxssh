//! Integration tests for `oxssh-proto`: bounded framing, 0-RTT sealing/unsealing,
//! anti-replay + dual-UDP deduplication, and redundancy envelope.

use oxssh_core::{HandshakeId, ResumeSecret, SessionId};
use oxssh_proto::*;

#[path = "proto_tests/capabilities_opt_in_defaults_and_tests.rs"]
mod capabilities_opt_in_defaults_and_tests;
#[path = "proto_tests/dual_udp_replay_dedup_actor_tests.rs"]
mod dual_udp_replay_dedup_actor_tests;
