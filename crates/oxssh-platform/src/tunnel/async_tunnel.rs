use super::*;

impl AsyncTunnel {
    /// Return the OS interface name assigned to this tunnel (e.g. `tun0`,
    /// `utun3`, `tap0`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the configured tunnel layer mode (Layer 3 `PointToPoint` or
    /// Layer 2 `Ethernet`).
    pub fn mode(&self) -> TunnelMode {
        self.mode
    }

    /// Return the current interface MTU in bytes.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Asynchronously read the next complete IP packet (TUN) or Ethernet frame
    /// (TAP) from the kernel interface.
    pub async fn read_packet(&mut self) -> Result<Vec<u8>> {
        #[cfg(any(
            target_os = "windows",
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "illumos",
        ))]
        {
            let n = self.device.recv(&mut self.read_buf).await?;
            Ok(self.read_buf[..n].to_vec())
        }
        #[cfg(not(any(
            target_os = "windows",
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "illumos",
        )))]
        {
            let _ = &mut self.read_buf;
            Err(OxError::Unsupported(
                "TUN/TAP devices are not supported on this platform".to_owned(),
            ))
        }
    }

    /// Asynchronously read the next packet into a caller-provided buffer.
    pub async fn read_packet_into(&self, buf: &mut [u8]) -> Result<usize> {
        #[cfg(any(
            target_os = "windows",
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "illumos",
        ))]
        {
            self.device.recv(buf).await.map_err(OxError::Io)
        }
        #[cfg(not(any(
            target_os = "windows",
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "illumos",
        )))]
        {
            let _ = buf;
            Err(OxError::Unsupported(
                "TUN/TAP devices are not supported on this platform".to_owned(),
            ))
        }
    }

    /// Asynchronously inject a raw IP packet (TUN) or Ethernet frame (TAP)
    /// into the kernel interface.
    pub async fn write_packet(&mut self, packet: &[u8]) -> Result<usize> {
        if packet.is_empty() {
            return Ok(0);
        }
        #[cfg(any(
            target_os = "windows",
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "illumos",
        ))]
        {
            self.device.send(packet).await.map_err(OxError::Io)
        }
        #[cfg(not(any(
            target_os = "windows",
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "illumos",
        )))]
        {
            Err(OxError::Unsupported(
                "TUN/TAP devices are not supported on this platform".to_owned(),
            ))
        }
    }
}

pub(super) fn format_unit_name(mode: TunnelMode, unit: u32) -> String {
    #[cfg(target_os = "macos")]
    {
        match mode {
            TunnelMode::PointToPoint => format!("utun{unit}"),
            TunnelMode::Ethernet => format!("feth{unit}"),
        }
    }
    #[cfg(target_os = "windows")]
    {
        match mode {
            TunnelMode::PointToPoint => format!("oxssh-tun{unit}"),
            TunnelMode::Ethernet => format!("oxssh-tap{unit}"),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        match mode {
            TunnelMode::PointToPoint => format!("tun{unit}"),
            TunnelMode::Ethernet => format!("tap{unit}"),
        }
    }
}

pub(super) fn map_open_tunnel_error(
    mode: TunnelMode,
    unit: Option<u32>,
    err: io::Error,
) -> OxError {
    let is_perm = err.kind() == io::ErrorKind::PermissionDenied || {
        #[cfg(unix)]
        {
            matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
        }
        #[cfg(windows)]
        {
            // ERROR_ACCESS_DENIED (5)
            err.raw_os_error() == Some(5)
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    };

    if is_perm {
        return OxError::PermissionDenied(format!(
            "cannot open {mode:?} tunnel device (unit={unit:?}): requires CAP_NET_ADMIN / root / Administrator privileges ({err})"
        ));
    }

    if err.kind() == io::ErrorKind::NotFound {
        return OxError::Unsupported(format!(
            "tunnel device driver unavailable for {mode:?} (is /dev/net/tun or Wintun installed?): {err}"
        ));
    }

    OxError::Io(err)
}

/// Open an asynchronous TUN (`TunnelMode::PointToPoint`) or TAP
/// (`TunnelMode::Ethernet`) interface.
///
/// Must be called from within a Tokio runtime context. Returns a clear
/// [`OxError::PermissionDenied`] error when the process lacks `CAP_NET_ADMIN`,
/// root, or Administrator privileges.
pub fn open_tunnel(mode: TunnelMode, unit: Option<u32>) -> Result<AsyncTunnel> {
    #[cfg(any(
        target_os = "windows",
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "illumos",
    ))]
    {
        let layer = match mode {
            TunnelMode::PointToPoint => Layer::L3,
            TunnelMode::Ethernet => {
                #[cfg(any(
                    target_os = "windows",
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "macos",
                    target_os = "openbsd",
                    target_os = "netbsd",
                ))]
                {
                    Layer::L2
                }
                #[cfg(not(any(
                    target_os = "windows",
                    target_os = "linux",
                    target_os = "freebsd",
                    target_os = "macos",
                    target_os = "openbsd",
                    target_os = "netbsd",
                )))]
                {
                    return Err(OxError::Unsupported(
                        "Ethernet (TAP / Layer 2) tunneling is not supported on this OS".to_owned(),
                    ));
                }
            }
        };

        let mut builder = DeviceBuilder::new().layer(layer);
        if let Some(u) = unit {
            builder = builder.name(format_unit_name(mode, u));
        }

        let device = builder
            .build_async()
            .map_err(|err| map_open_tunnel_error(mode, unit, err))?;

        let name = device.name().unwrap_or_else(|_| match unit {
            Some(u) => format_unit_name(mode, u),
            None => match mode {
                TunnelMode::PointToPoint => "tun".to_owned(),
                TunnelMode::Ethernet => "tap".to_owned(),
            },
        });
        let mtu = device.mtu().unwrap_or(1500);

        Ok(AsyncTunnel {
            device,
            mode,
            name,
            mtu,
            read_buf: vec![0u8; TUNNEL_READ_BUF_BYTES],
        })
    }

    #[cfg(not(any(
        target_os = "windows",
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "illumos",
    )))]
    {
        let _ = (mode, unit);
        Err(OxError::Unsupported(
            "TUN/TAP devices are not supported on this platform".to_owned(),
        ))
    }
}
