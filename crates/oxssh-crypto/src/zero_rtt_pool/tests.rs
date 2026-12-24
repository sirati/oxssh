use super::*;
use oxssh_core::{ResumeSecret, SessionId};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;

fn unique_temp_dir(label: &str) -> PathBuf {
    let mut r = [0u8; 8];
    rand::rng().fill_bytes(&mut r);
    let dir = std::env::temp_dir().join(format!("oxssh-zpool-{label}-{}", hex::encode(r)));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn gen_ed25519_key(comment: &str) -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    let mut key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    key.set_comment(comment);
    key
}

fn sample_resume_intent() -> ZeroRttIntent {
    ZeroRttIntent::ResumeSession {
        session_id: SessionId([0x11; 16]),
        resume_secret: ResumeSecret([0x22; 32]),
        last_acked_offset: 98_765,
    }
}

mod burns_and_zeroizes_after_sibling_tests;
mod concurrent_vault_pop_tests;
mod ed25519_resume_envelope_fits_well_tests;
mod host_key_rotation_invalidates_all_tests;
mod parallel_spearheads_unlinkable_replay_rejected_tests;
mod session_scoped_challenges_strict_scoping_tests;
mod sharded_blinded_tag_unlinkability_full_tests;
mod ssh_agent_single_touch_across_tests;
mod tls_bound_general_login_tests;
