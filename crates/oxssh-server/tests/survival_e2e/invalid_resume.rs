//! Refuse direct holder connections with either incorrect credential.
use super::*;

pub(super) async fn check(
    params: &ConnectParams,
    handoff: SessionHandoffInfo,
    resume_secret: &oxssh_core::ResumeSecret,
) {
    // 4a. Security checks on direct `--session-holder`: wrong cert SHA-256 pin MUST fail!
    let mut bad_pin_handoff = handoff;
    bad_pin_handoff.holder_cert_sha256[0] ^= 0x01;
    let mut bad_pin_params = DirectHolderConnectParams::from_connect_params(
        params,
        bad_pin_handoff,
        resume_secret.clone(),
    );
    bad_pin_params.connect_timeout = Duration::from_secs(3);
    assert!(
        HandshakeRacer::connect_direct_holder_udp_only(bad_pin_params)
            .await
            .is_err(),
        "mismatched holder_cert_sha256 pin MUST be strictly rejected"
    );

    // Wrong 256-bit resume_secret MUST fail!
    let mut wrong_secret = resume_secret.clone();
    wrong_secret.0[31] ^= 0xff;
    let mut bad_sec_params =
        DirectHolderConnectParams::from_connect_params(params, handoff, wrong_secret);
    bad_sec_params.connect_timeout = Duration::from_secs(3);
    assert!(
        HandshakeRacer::connect_direct_holder_udp_only(bad_sec_params)
            .await
            .is_err(),
        "wrong resume_secret MUST be rejected by direct --session-holder"
    );
}
