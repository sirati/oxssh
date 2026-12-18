use super::*;

#[test]
fn server_hello_must_respect_version_and_client_opt_ins() {
    let offered = Capabilities::client_default();
    let hello = |version, duplicate_winner, capabilities| OxMessage::ServerHello {
        version,
        accepted: true,
        duplicate_winner,
        capabilities,
        server_time_ms: 0,
        banner: None,
        resumed_session: None,
    };
    let v = OXSSH_PROTO_VERSION;
    assert!(validate_server_hello(&hello(v, false, offered), offered).is_ok());
    assert!(validate_server_hello(&hello(v, false, Capabilities::default()), offered).is_ok());
    assert!(validate_server_hello(&hello(v + 1, false, offered), offered).is_err());
    assert!(validate_server_hello(&hello(v, true, offered), offered).is_err());
    assert!(validate_server_hello(&hello(v, false, Capabilities::all()), offered).is_err());
}
