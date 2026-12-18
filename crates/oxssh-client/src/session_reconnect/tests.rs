use super::*;
use oxssh_crypto::{
    ChallengeVerifyOutcome, HostKeyPair, ServerChallengePool, ServerChallengePoolConfig,
};
use oxssh_proto::ZeroRttIntent;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

fn count_entries_in_dir(dir: &PathBuf) -> usize {
    fs::read_dir(dir).map(|it| it.count()).unwrap_or(0)
}

mod e2e_replenish_from_client_and_tests;
mod pregenerates_three_batches_of_eight_tests;
