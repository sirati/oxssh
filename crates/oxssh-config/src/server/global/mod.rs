//! Global server directives. A handler claims only its own keys.
//! Parse errors propagate immediately, before any compatibility fallback.
use super::*;
mod authentication;
mod forwarding;
mod limits;
mod listeners;
mod session;
mod transport;

struct Directive<'a> {
    key: &'a str,
    rest: &'a str,
}

impl Directive<'_> {
    fn tokens(&self) -> Result<Vec<String>> {
        split_config_tokens(self.rest)
    }

    fn first(&self) -> Result<String> {
        self.tokens()?
            .into_iter()
            .next()
            .ok_or_else(|| OxError::Config(format!("missing argument for '{}'", self.key)))
    }
}

pub(super) fn apply(state: &mut SshdConfigParser, key: &str, rest: &str) -> Result<()> {
    let option = Directive { key, rest };
    if listeners::apply(state, &option)?
        || authentication::apply(state, &option)?
        || forwarding::apply(state, &option)?
        || session::apply(state, &option)?
        || limits::apply(state, &option)?
        || transport::apply(state, &option)?
    {
        return Ok(());
    }
    openssh::unsupported(key, rest)
}
