//! Zero-lock, `#![forbid(unsafe_code)]` streaming ANSI escape-sequence passthrough
//! extractor for OxSSH's double-sided `--screen-diff` engine.
//!
//! Ensures 100% terminal protocol compliance in `--screen-diff` mode: every escape
//! sequence, mode toggle, query, or side-effect that cannot be represented solely
//! by [`crate::ScreenSnapshot`]'s cell grid is captured verbatim across arbitrary
//! PTY chunk boundaries and forwarded upstream to the user's real local terminal:
//! - Standalone `BEL` (`\x07`)
//! - All `OSC` sequences except `OSC 0`/`OSC 2` window titles (handled by `ScreenSnapshot.title`):
//!   `OSC 1`, `4`, `7`, `8`, `9`, `10..19`, `22`, `52` (clipboard), `99`, `104`,
//!   `110..112`, `133`, `633`, `777`, `1337`, and any custom/future OSC
//! - All `DCS` sequences except iTerm2 sync-update (`=1s`/`=2s`): Sixel, `DECRQSS`,
//!   `XTGETTCAP`, `tmux` passthrough, etc.
//! - All `APC` (Kitty graphics `\x1b_G...`), `PM`, and `SOS` sequences (excluding
//!   OxSSH's internal `\x1b_OXSSH1;...` frames)
//! - All terminal queries: `DA1`/`DA2`/`DA3` (`CSI [>=] c`), `DECID` (`ESC Z`),
//!   `DSR`/`CPR`/`DECXCPR`/color-scheme `DSR` (`CSI [?] Ps n`), `XTVERSION` (`CSI > q`),
//!   all `DECRQM` (`CSI [?] Ps $ p` except `?2026$p` which the server answers locally),
//!   Kitty keyboard query (`CSI ? u`), `XTQMODKEYS` (`CSI ? Ps m`), `modifyOtherKeys`
//!   (`CSI > 4 ; Ps m`), `XTWINOPS` (`CSI Ps t`), `XTSMGRAPHICS` (`CSI ? ... S`),
//!   `DECREQTPARM` (`CSI Ps x`), and `XTSAVE`/`XTRESTORE` (`CSI ? Ps s/r`)
//! - All unmodeled DEC private modes (`CSI ? Ps h/l`) and ANSI modes (`CSI Ps h/l`),
//!   tracked across the session so full reconnect resyncs also restore them!

use std::collections::BTreeMap;
use std::fmt::Write as _;

use oxssh_core::MAX_FRAME_BYTES;

/// Maximum buffered bytes for a single string sequence (OSC / DCS / APC / PM / SOS).
const MAX_STRING_SEQ_BYTES: usize = 256 * 1024;

/// Maximum buffered parameter/intermediate bytes for a single CSI sequence.
const MAX_CSI_PARAMS_BYTES: usize = 256;

/// String-terminated sequence type (`ESC P`, `ESC _`, `ESC ^`, `ESC X`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringKind {
    Dcs,
    Apc,
    Pm,
    Sos,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Ground,
    Esc,
    EscIntermediate,
    Csi,
    Osc,
    OscEsc,
    StringSeq(StringKind),
    StringEsc(StringKind),
}

/// Streaming ANSI passthrough extractor owned by [`crate::ScreenDiffEngine`].
#[derive(Debug, Clone)]
pub struct AnsiPassthroughExtractor {
    state: ParserState,
    seq_buf: Vec<u8>,
    seq_overflow: bool,
    pending: Vec<u8>,
    /// Extracted raw OxSSH private APC (`\x1b_OXSSH1;...\x1b\\`) and tmux-wrapped
    /// extension frames stripped from visible passthrough for server-side interception.
    oxssh_ext_frames: Vec<u8>,
    /// Active custom DEC private modes (`CSI ? Ps h`) not already modeled in `ScreenSnapshot`.
    active_private_modes: BTreeMap<u16, bool>,
    /// Active custom standard ANSI modes (`CSI Ps h`) not already modeled in `ScreenSnapshot`.
    active_ansi_modes: BTreeMap<u16, bool>,
    /// Active xterm `modifyOtherKeys` level (`CSI > 4 ; N m`), if non-zero.
    modify_other_keys: Option<u8>,
}

#[cfg(test)]
mod tests;

impl StringKind {
    const fn introducer(self) -> &'static [u8] {
        match self {
            Self::Dcs => b"\x1bP",
            Self::Apc => b"\x1b_",
            Self::Pm => b"\x1b^",
            Self::Sos => b"\x1bX",
        }
    }
}

mod ansi_passthrough_extractor_emit_csi_verbatim;
mod ansi_passthrough_extractor_new;
mod modeled_private_mode;
use modeled_private_mode::*;
mod strip_oxssh_ext;
mod strip_oxssh_ext_dcs;
pub(crate) use strip_oxssh_ext::OxsshExtStripper;
