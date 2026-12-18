use super::*;

/// `PermitRootLogin` setting (`yes|no|prohibit-password|forced-commands-only`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PermitRootLogin {
    Yes,
    No,
    #[default]
    ProhibitPassword,
    ForcedCommandsOnly,
}

impl PermitRootLogin {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" => Ok(Self::Yes),
            "no" | "false" => Ok(Self::No),
            "prohibit-password" | "without-password" => Ok(Self::ProhibitPassword),
            "forced-commands-only" => Ok(Self::ForcedCommandsOnly),
            other => Err(OxError::Config(format!(
                "invalid PermitRootLogin '{other}'"
            ))),
        }
    }
}

impl fmt::Display for PermitRootLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::ProhibitPassword => "prohibit-password",
            Self::ForcedCommandsOnly => "forced-commands-only",
        })
    }
}

impl Serialize for PermitRootLogin {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PermitRootLogin {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct PermitRootVisitor;
        impl Visitor<'_> for PermitRootVisitor {
            type Value = PermitRootLogin;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'yes'|'no'|'prohibit-password'|'forced-commands-only'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    PermitRootLogin::Yes
                } else {
                    PermitRootLogin::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                PermitRootLogin::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(PermitRootVisitor)
    }
}

/// Forwarding permission (`yes|no|local|remote`, also accepting `all` and TOML booleans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AllowForwarding {
    #[default]
    Yes,
    No,
    Local,
    Remote,
}

impl AllowForwarding {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "yes" | "all" | "true" => Ok(Self::Yes),
            "no" | "false" => Ok(Self::No),
            "local" => Ok(Self::Local),
            "remote" => Ok(Self::Remote),
            other => Err(OxError::Config(format!(
                "invalid forwarding policy '{other}': expected yes|no|local|remote"
            ))),
        }
    }

    pub const fn allows_local(self) -> bool {
        matches!(self, Self::Yes | Self::Local)
    }

    pub const fn allows_remote(self) -> bool {
        matches!(self, Self::Yes | Self::Remote)
    }

    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::No)
    }
}

impl fmt::Display for AllowForwarding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Local => "local",
            Self::Remote => "remote",
        })
    }
}

impl Serialize for AllowForwarding {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AllowForwarding {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct AllowFwdVisitor;
        impl Visitor<'_> for AllowFwdVisitor {
            type Value = AllowForwarding;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'yes'|'no'|'local'|'remote'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    AllowForwarding::Yes
                } else {
                    AllowForwarding::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                AllowForwarding::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(AllowFwdVisitor)
    }
}

/// Server `GatewayPorts` setting (`no|yes|clientspecified`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerGatewayPorts {
    #[default]
    No,
    Yes,
    ClientSpecified,
}

impl ServerGatewayPorts {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "no" | "false" => Ok(Self::No),
            "yes" | "true" => Ok(Self::Yes),
            "clientspecified" => Ok(Self::ClientSpecified),
            other => Err(OxError::Config(format!(
                "invalid GatewayPorts '{other}': expected no|yes|clientspecified"
            ))),
        }
    }
}

impl fmt::Display for ServerGatewayPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::ClientSpecified => "clientspecified",
        })
    }
}

impl Serialize for ServerGatewayPorts {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ServerGatewayPorts {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct GatewayVisitor;
        impl Visitor<'_> for GatewayVisitor {
            type Value = ServerGatewayPorts;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'no'|'yes'|'clientspecified'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    ServerGatewayPorts::Yes
                } else {
                    ServerGatewayPorts::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                ServerGatewayPorts::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(GatewayVisitor)
    }
}
