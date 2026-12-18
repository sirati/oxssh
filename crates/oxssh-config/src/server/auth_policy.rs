//! Authentication methods and key policy are separate from transport negotiation.
//! An empty allowlist must not restore a broader set of authentication methods.
use super::*;

mod algorithms;
mod methods;
pub(super) use methods::default_methods;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerKeyPolicy {
    pub authorized_principals_file: Option<String>,
    pub authorized_principals_command: Option<String>,
    pub authorized_principals_command_user: Option<String>,
    pub pubkey_accepted_algorithms: Option<String>,
    pub ca_signature_algorithms: Option<String>,
    pub required_rsa_size: Option<u32>,
    pub pubkey_auth_options: Option<String>,
}

impl ServerKeyPolicy {
    pub(super) fn inherit(&mut self, fallback: &Self) {
        macro_rules! field {
            ($($name:ident),*) => {$(
                if self.$name.is_none() {
                    self.$name.clone_from(&fallback.$name);
                }
            )*}
        }
        field!(
            authorized_principals_file,
            authorized_principals_command,
            authorized_principals_command_user,
            pubkey_accepted_algorithms,
            ca_signature_algorithms,
            required_rsa_size,
            pubkey_auth_options
        );
    }

    fn set(&mut self, name: &str, rest: &str, replace: bool) -> Result<bool> {
        let field = match name {
            "authorizedprincipalsfile" => &mut self.authorized_principals_file,
            "authorizedprincipalscommand" => &mut self.authorized_principals_command,
            "authorizedprincipalscommanduser" => &mut self.authorized_principals_command_user,
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
                &mut self.pubkey_accepted_algorithms
            }
            "casignaturealgorithms" => &mut self.ca_signature_algorithms,
            "pubkeyauthoptions" => &mut self.pubkey_auth_options,
            "requiredrsasize" => {
                let size = parse_size(&one(name, rest)?)?;
                if replace || self.required_rsa_size.is_none() {
                    self.required_rsa_size = Some(size);
                }
                return Ok(true);
            }
            _ => return Ok(false),
        };
        let value = if name == "authorizedprincipalscommand" {
            check_command(rest)?;
            rest.to_owned()
        } else if name == "pubkeyauthoptions" {
            split_config_tokens(rest)?.join(" ").to_ascii_lowercase()
        } else {
            one(name, rest)?
        };
        match name {
            "pubkeyauthoptions" => check_options(&value)?,
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" | "casignaturealgorithms" => {
                algorithms::check_list(&value)?
            }
            _ => {}
        }
        if replace || field.is_none() {
            *field = Some(value);
        }
        Ok(true)
    }

    pub fn touch_required(&self) -> bool {
        self.has_option("touch-required")
    }
    pub fn verify_required(&self) -> bool {
        self.has_option("verify-required")
    }
    /// Explicit number of rejected SSH2 public key queries exempt from MaxAuthTries.
    pub fn max_pk_ok(&self) -> Option<u32> {
        self.pubkey_auth_options
            .as_deref()?
            .split([',', ' '])
            .rev()
            .find_map(|s| {
                let (option, n) = s.split_once(':')?;
                option.eq_ignore_ascii_case("max-pk-ok").then_some(())?;
                n.parse::<u8>().ok().map(u32::from)
            })
    }

    fn has_option(&self, option: &str) -> bool {
        self.pubkey_auth_options
            .as_deref()
            .is_some_and(|s| s.split([',', ' ']).any(|v| v.eq_ignore_ascii_case(option)))
    }

    fn validate(&self) -> Result<()> {
        if let Some(size) = self.required_rsa_size {
            parse_size(&size.to_string())?;
        }
        if let Some(options) = &self.pubkey_auth_options {
            check_options(options)?;
        }
        for list in [
            &self.pubkey_accepted_algorithms,
            &self.ca_signature_algorithms,
        ]
        .into_iter()
        .flatten()
        {
            algorithms::check_list(list)?;
        }
        if let Some(cmd) = &self.authorized_principals_command {
            check_command(cmd)?;
            if !cmd.eq_ignore_ascii_case("none")
                && self
                    .authorized_principals_command_user
                    .as_deref()
                    .is_none_or(|u| u.is_empty() || u.eq_ignore_ascii_case("none"))
            {
                return Err(OxError::Config(
                    "AuthorizedPrincipalsCommand requires AuthorizedPrincipalsCommandUser".into(),
                ));
            }
        }
        Ok(())
    }
}

fn one(name: &str, rest: &str) -> Result<String> {
    let values = split_config_tokens(rest)?;
    match values.as_slice() {
        [one] if !one.is_empty() => Ok(one.clone()),
        _ => Err(OxError::Config(format!(
            "{name} expects exactly one nonempty argument"
        ))),
    }
}

fn check_command(spec: &str) -> Result<()> {
    if spec.eq_ignore_ascii_case("none") {
        return Ok(());
    }
    let argv = split_config_tokens(spec)?;
    if !argv.first().is_some_and(|s| Path::new(s).is_absolute()) {
        return Err(OxError::Config(
            "AuthorizedPrincipalsCommand requires an absolute program path".into(),
        ));
    }
    for arg in &argv[1..] {
        let mut chars = arg.chars();
        while let Some(c) = chars.next() {
            if c == '%'
                && !chars
                    .next()
                    .is_some_and(|code| "%FfhiKksTtUu".contains(code))
            {
                return Err(OxError::Config("unsupported AuthorizedPrincipalsCommand token (endpoint and routing context unavailable)".into()));
            }
        }
    }
    Ok(())
}

fn parse_size(value: &str) -> Result<u32> {
    value
        .parse()
        .ok()
        .filter(|n| *n >= 1024)
        .ok_or_else(|| OxError::Config("RequiredRSASize must be at least 1024 bits".into()))
}

fn check_options(value: &str) -> Result<()> {
    if value.to_ascii_lowercase().split([',', ' ']).all(|v| {
        matches!(v, "none" | "touch-required" | "verify-required")
            || v.strip_prefix("max-pk-ok:")
                .is_some_and(|n| n.parse::<u8>().is_ok())
    }) {
        Ok(())
    } else {
        Err(OxError::Config("invalid PubkeyAuthOptions".into()))
    }
}

fn refusal(rest: &str) -> Result<bool> {
    match one("RefuseConnection", rest)?.to_ascii_lowercase().as_str() {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(OxError::Config("RefuseConnection expects yes or no".into())),
    }
}

impl SshdConfigParser {
    pub(super) fn parse_auth_policy(&mut self, name: &str, rest: &str) -> Result<bool> {
        if name == "refuseconnection" {
            let value = refusal(rest)?;
            if let Some(block) = &mut self.current_match {
                block.refuse_connection.get_or_insert(value);
            } else if !self.global_set.refuse_connection {
                self.cfg.refuse_connection = value;
                self.global_set.refuse_connection = true;
            }
            return Ok(true);
        }
        if name == "authenticationmethods" {
            let value = methods::parse(rest)?;
            if let Some(block) = &mut self.current_match {
                block.authentication_methods.get_or_insert(value);
            } else if !self.global_set.authentication_methods {
                self.cfg.authentication_methods = value;
                self.global_set.authentication_methods = true;
            }
            return Ok(true);
        }
        let policy = match &mut self.current_match {
            Some(m) => &mut m.key_policy,
            None => &mut self.cfg.key_policy,
        };
        policy.set(name, rest, false)
    }
}

impl ServerConfig {
    /// Apply a command-line override for a lowercase sshd authentication directive.
    pub fn apply_auth_directive(&mut self, name: &str, rest: &str) -> Result<bool> {
        if name == "authenticationmethods" {
            self.authentication_methods = methods::parse(rest)?;
            return Ok(true);
        }
        if name == "refuseconnection" {
            self.refuse_connection = refusal(rest)?;
            return Ok(true);
        }
        self.key_policy.set(name, rest, true)
    }

    pub(super) fn validate_auth_policy(&self) -> Result<()> {
        self.key_policy.validate()?;
        self.validate_methods(None)?;
        for m in &self.match_blocks {
            let mut policy = m.key_policy.clone();
            policy.inherit(&self.key_policy);
            policy.validate()?;
            self.validate_methods(Some(m))?;
        }
        Ok(())
    }
}

impl EffectiveServerConfig {
    pub(super) fn dump_auth_policy(&self, out: &mut String) {
        let p = &self.key_policy;
        out.push_str(&format!(
            "authenticationmethods {}\n",
            self.authentication_methods.join(" ")
        ));
        out.push_str(&format!(
            "requiredrsasize {}\n",
            p.required_rsa_size.unwrap_or(2048).max(2048)
        ));
        for (name, value) in [
            ("authorizedprincipalsfile", &p.authorized_principals_file),
            (
                "authorizedprincipalscommand",
                &p.authorized_principals_command,
            ),
            (
                "authorizedprincipalscommanduser",
                &p.authorized_principals_command_user,
            ),
            ("pubkeyauthoptions", &p.pubkey_auth_options),
        ] {
            out.push_str(&format!("{name} {}\n", value.as_deref().unwrap_or("none")));
        }
        p.dump_signature_lists(out);
    }
}
