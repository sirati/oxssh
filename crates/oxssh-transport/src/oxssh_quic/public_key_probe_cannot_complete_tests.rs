use super::*;

#[test]
fn public_key_probe_cannot_complete_authentication() {
    let reply = |ok, key_accepted_probe| OxMessage::AuthResult {
        ok,
        key_accepted_probe,
        message: String::new(),
        server_x25519_pub: None,
    };
    assert!(probe_accepted(reply(false, true)).unwrap());
    assert!(!probe_accepted(reply(false, false)).unwrap());
    assert!(probe_accepted(reply(true, false)).is_err());
    assert!(probe_accepted(reply(true, true)).is_err());
}
