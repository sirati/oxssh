use super::*;

pub(super) fn is_compat_openssh_keyword(lower: &str) -> bool {
    CLIENT_CONFIG_OPTIONS
        .iter()
        .any(|opt| opt.is_compat && opt.name.eq_ignore_ascii_case(lower))
}

pub(super) fn is_known_client_keyword(lower: &str) -> bool {
    CLIENT_CONFIG_OPTIONS
        .iter()
        .any(|opt| opt.name.eq_ignore_ascii_case(lower))
}
