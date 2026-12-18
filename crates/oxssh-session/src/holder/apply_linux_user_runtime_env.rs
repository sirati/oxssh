use super::*;

/// Core implementation of [`apply_linux_user_runtime_env`] accepting an explicit
/// `runtime_base` directory (production passes `/run/user`).
#[cfg(target_os = "linux")]
pub fn apply_linux_user_runtime_env_with_base(
    env: &mut Vec<(String, String)>,
    uid: u32,
    runtime_base: &Path,
    inherited_xdg_set: bool,
    inherited_dbus_set: bool,
) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let runtime_dir = runtime_base.join(uid.to_string());
    let dir_valid = std::fs::symlink_metadata(&runtime_dir)
        .ok()
        .is_some_and(|meta| meta.file_type().is_dir() && meta.uid() == uid);
    if !dir_valid {
        return;
    }

    if !inherited_xdg_set && !env.iter().any(|(k, _)| k == "XDG_RUNTIME_DIR") {
        env.push((
            "XDG_RUNTIME_DIR".to_owned(),
            runtime_dir.to_string_lossy().into_owned(),
        ));
    }

    let bus_path = runtime_dir.join("bus");
    let bus_valid = std::fs::symlink_metadata(&bus_path)
        .ok()
        .is_some_and(|meta| meta.file_type().is_socket() && meta.uid() == uid);
    if bus_valid && !inherited_dbus_set && !env.iter().any(|(k, _)| k == "DBUS_SESSION_BUS_ADDRESS")
    {
        env.push((
            "DBUS_SESSION_BUS_ADDRESS".to_owned(),
            format!("unix:path={}", bus_path.to_string_lossy()),
        ));
    }
}
