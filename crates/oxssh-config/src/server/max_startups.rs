use super::*;

/// Server `PermitTunnel` setting (`no|yes|point-to-point|ethernet`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PermitTunnel {
    #[default]
    No,
    Yes,
    PointToPoint,
    Ethernet,
}

impl PermitTunnel {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "no" | "false" => Ok(Self::No),
            "yes" | "true" => Ok(Self::Yes),
            "point-to-point" => Ok(Self::PointToPoint),
            "ethernet" => Ok(Self::Ethernet),
            other => Err(OxError::Config(format!(
                "invalid PermitTunnel '{other}': expected no|yes|point-to-point|ethernet"
            ))),
        }
    }
}

impl fmt::Display for PermitTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::PointToPoint => "point-to-point",
            Self::Ethernet => "ethernet",
        })
    }
}

impl Serialize for PermitTunnel {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PermitTunnel {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct TunnelVisitor;
        impl Visitor<'_> for TunnelVisitor {
            type Value = PermitTunnel;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'no'|'yes'|'point-to-point'|'ethernet'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    PermitTunnel::Yes
                } else {
                    PermitTunnel::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                PermitTunnel::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(TunnelVisitor)
    }
}

/// OpenSSH `MaxStartups` random early drop specification (`start:rate:full`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxStartups {
    /// Unauthenticated connection threshold at which early dropping starts.
    pub start: usize,
    /// Initial drop probability percentage (`0..=100`) at `start`.
    pub rate: u8,
    /// Hard cap where 100% of new unauthenticated connections are refused.
    pub full: usize,
}

impl Default for MaxStartups {
    fn default() -> Self {
        Self {
            start: DEFAULT_MAX_STARTUPS,
            rate: 30,
            full: DEFAULT_MAX_STARTUPS * 2,
        }
    }
}

impl MaxStartups {
    /// Parses either `"start:rate:full"` (e.g. `"10:30:100"`) or a single integer `"64"`.
    pub fn parse_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        match parts.as_slice() {
            [only] => {
                let n: usize = only
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups '{s}'")))?;
                Ok(Self {
                    start: n,
                    rate: 100,
                    full: n,
                })
            }
            [a, b, c] => {
                let start: usize = a
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups start in '{s}'")))?;
                let rate: u8 = b
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups rate in '{s}'")))?;
                let full: usize = c
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups full in '{s}'")))?;
                Ok(Self { start, rate, full })
            }
            _ => Err(OxError::Config(format!(
                "invalid MaxStartups '{s}': expected 'N' or 'start:rate:full'"
            ))),
        }
    }
}

impl fmt::Display for MaxStartups {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.start, self.rate, self.full)
    }
}

impl Serialize for MaxStartups {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MaxStartups {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct MaxStartupsVisitor;
        impl<'de> Visitor<'de> for MaxStartupsVisitor {
            type Value = MaxStartups;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("integer, 'start:rate:full' string, or { start, rate, full } table")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                let n = usize::try_from(v).map_err(E::custom)?;
                Ok(MaxStartups {
                    start: n,
                    rate: 100,
                    full: n,
                })
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                let n = usize::try_from(v).map_err(E::custom)?;
                Ok(MaxStartups {
                    start: n,
                    rate: 100,
                    full: n,
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                MaxStartups::parse_str(v).map_err(E::custom)
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                let mut start = None;
                let mut rate = None;
                let mut full = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "start" => start = Some(map.next_value()?),
                        "rate" => rate = Some(map.next_value()?),
                        "full" => full = Some(map.next_value()?),
                        other => {
                            return Err(de::Error::unknown_field(other, &["start", "rate", "full"]));
                        }
                    }
                }
                let def = MaxStartups::default();
                let start = start.unwrap_or(def.start);
                Ok(MaxStartups {
                    start,
                    rate: rate.unwrap_or(def.rate),
                    full: full.unwrap_or(start.max(def.full)),
                })
            }
        }
        d.deserialize_any(MaxStartupsVisitor)
    }
}
