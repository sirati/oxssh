use super::*;

#[test]
fn unit_naming_matches_platform() {
    let tun = format_unit_name(TunnelMode::PointToPoint, 3);
    let tap = format_unit_name(TunnelMode::Ethernet, 4);
    assert!(tun.ends_with('3'));
    assert!(tap.ends_with('4'));
}

#[test]
fn permission_error_mapping_reports_permission_denied() {
    let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "operation not permitted");
    let mapped = map_open_tunnel_error(TunnelMode::PointToPoint, Some(0), io_err);
    assert!(matches!(mapped, OxError::PermissionDenied(_)));
}

#[cfg(unix)]
#[tokio::test]
async fn open_tunnel_reports_clean_error_when_unprivileged() {
    if crate::privsep::current_euid() == 0 {
        // Skip negative unprivileged assertion when test runner is root.
        return;
    }
    let err = match open_tunnel(TunnelMode::PointToPoint, None) {
        Ok(_) => return, // Environment granted CAP_NET_ADMIN; device opens cleanly and drops here.
        Err(err) => err,
    };
    assert!(
        matches!(err, OxError::PermissionDenied(_) | OxError::Unsupported(_)),
        "expected clean PermissionDenied or Unsupported error without CAP_NET_ADMIN, got: {err:?}"
    );
}
