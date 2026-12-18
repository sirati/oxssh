use super::*;

impl AnsiExtStreamParser {
    pub(super) fn step(
        &mut self,
        byte: u8,
        clean: &mut Vec<u8>,
        messages: &mut Vec<AnsiExtMessage>,
    ) {
        match self.state {
            ParserState::Ground => {
                if byte == 0x1b {
                    self.pending_raw.clear();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                } else {
                    clean.push(byte);
                }
            }
            ParserState::Esc => match byte {
                b'_' => {
                    self.pending_raw.push(b'_');
                    self.state = ParserState::ApcMatchPrefix;
                }
                b'P' => {
                    self.pending_raw.push(b'P');
                    self.state = ParserState::DcsMatchPrefix;
                }
                0x1b => {
                    // Emit previous ESC and keep the new ESC pending.
                    clean.push(0x1b);
                }
                other => {
                    clean.push(0x1b);
                    clean.push(other);
                    self.reset_discard();
                }
            },
            ParserState::ApcMatchPrefix => {
                let idx = self.pending_raw.len();
                if idx < APC_PREFIX.len() && byte == APC_PREFIX[idx] {
                    self.pending_raw.push(byte);
                    if self.pending_raw.len() == APC_PREFIX.len() {
                        self.state = ParserState::ApcPayload;
                    }
                } else {
                    // Not an OXSSH APC frame (e.g. Kitty `\x1b_G...`); pass through untouched.
                    self.flush_to_clean(clean);
                    self.step(byte, clean, messages);
                }
            }
            ParserState::ApcPayload => {
                if byte == 0x1b {
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::ApcEsc;
                } else if !is_apc_payload_byte(byte) {
                    // Interrupted or corrupted OXSSH1 frame; drop partial frame and reprocess byte.
                    self.malformed_frames = self.malformed_frames.saturating_add(1);
                    warn!(byte, "aborting malformed OXSSH1 APC frame on illegal byte");
                    self.reset_discard();
                    self.step(byte, clean, messages);
                } else if self.pending_raw.len() + 1 + APC_ST.len() > MAX_ANSI_FRAME_BYTES {
                    self.oversized_frames = self.oversized_frames.saturating_add(1);
                    warn!("aborting oversized OXSSH1 APC frame");
                    self.pending_raw.clear();
                    self.state = ParserState::ApcOversizedDrain;
                } else {
                    self.pending_raw.push(byte);
                }
            }
            ParserState::ApcEsc => {
                if byte == b'\\' {
                    self.pending_raw.push(b'\\');
                    match decode_apc_frame(&self.pending_raw) {
                        Ok(msg) => messages.push(msg),
                        Err(err) => {
                            self.malformed_frames = self.malformed_frames.saturating_add(1);
                            warn!(error = %err, "dropping invalid OXSSH1 APC frame");
                        }
                    }
                    self.reset_discard();
                } else {
                    // Unexpected ESC inside APC payload (e.g. truncated frame followed by CSI).
                    self.malformed_frames = self.malformed_frames.saturating_add(1);
                    warn!("aborting truncated OXSSH1 APC frame before ST");
                    self.reset_discard();
                    // Reprocess the ESC + current byte as a fresh escape sequence.
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                }
            }
            ParserState::ApcOversizedDrain => {
                if byte == 0x1b {
                    self.state = ParserState::ApcOversizedDrainEsc;
                } else if !is_apc_payload_byte(byte) {
                    self.reset_discard();
                    self.step(byte, clean, messages);
                }
            }
            ParserState::ApcOversizedDrainEsc => {
                if byte == b'\\' {
                    self.reset_discard();
                } else {
                    self.reset_discard();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                }
            }
            ParserState::DcsMatchPrefix => {
                let idx = self.pending_raw.len();
                if idx < TMUX_DCS_PREFIX.len() && byte == TMUX_DCS_PREFIX[idx] {
                    self.pending_raw.push(byte);
                    if self.pending_raw.len() == TMUX_DCS_PREFIX.len() {
                        self.dcs_inner.clear();
                        self.dcs_confirmed_oxssh = false;
                        self.state = ParserState::DcsBody;
                    }
                } else {
                    // Non-tmux DCS sequence; pass through untouched.
                    self.flush_to_clean(clean);
                    self.step(byte, clean, messages);
                }
            }
            ParserState::DcsBody => {
                if self.pending_raw.len() + 1 >= MAX_ANSI_FRAME_BYTES {
                    if self.dcs_confirmed_oxssh {
                        self.oversized_frames = self.oversized_frames.saturating_add(1);
                        warn!("aborting oversized tmux-wrapped OXSSH1 frame");
                        self.pending_raw.clear();
                        self.dcs_inner.clear();
                        // This byte may be the first half of the final ST.
                        self.state = if byte == 0x1b {
                            ParserState::DcsOversizedDrainEsc
                        } else {
                            ParserState::DcsOversizedDrain
                        };
                    } else {
                        self.flush_to_clean(clean);
                        self.step(byte, clean, messages);
                    }
                    return;
                }
                self.pending_raw.push(byte);
                if byte == 0x1b {
                    self.state = ParserState::DcsEsc;
                } else {
                    self.dcs_inner.push(byte);
                    if !self.dcs_confirmed_oxssh {
                        match classify_oxssh_tmux_inner(&self.dcs_inner, 0) {
                            TmuxInnerMatch::Confirmed => self.dcs_confirmed_oxssh = true,
                            TmuxInnerMatch::Partial => {}
                            TmuxInnerMatch::Mismatch => {
                                // Normal tmux passthrough (e.g. OSC 52 or Kitty); emit untouched.
                                self.flush_to_clean(clean);
                            }
                        }
                    }
                }
            }
            ParserState::DcsEsc => {
                if byte == 0x1b {
                    if self.pending_raw.len() + 1 >= MAX_ANSI_FRAME_BYTES {
                        if self.dcs_confirmed_oxssh {
                            self.oversized_frames = self.oversized_frames.saturating_add(1);
                            warn!("aborting oversized tmux-wrapped OXSSH1 frame");
                            self.pending_raw.clear();
                            self.dcs_inner.clear();
                            self.state = ParserState::DcsOversizedDrain;
                        } else {
                            self.flush_to_clean(clean);
                            self.step(byte, clean, messages);
                        }
                        return;
                    }
                    // Escaped ESC (`\x1b\x1b`) inside tmux DCS body.
                    self.pending_raw.push(0x1b);
                    self.dcs_inner.push(0x1b);
                    self.state = ParserState::DcsBody;
                    if !self.dcs_confirmed_oxssh {
                        match classify_oxssh_tmux_inner(&self.dcs_inner, 0) {
                            TmuxInnerMatch::Confirmed => self.dcs_confirmed_oxssh = true,
                            TmuxInnerMatch::Partial => {}
                            TmuxInnerMatch::Mismatch => self.flush_to_clean(clean),
                        }
                    }
                } else if byte == b'\\' {
                    // End of outer tmux DCS envelope (`\x1b\\`).
                    self.pending_raw.push(b'\\');
                    if self.dcs_confirmed_oxssh
                        || self.dcs_inner.starts_with(APC_PREFIX)
                        || self.dcs_inner.starts_with(TMUX_DCS_PREFIX)
                    {
                        match decode_apc_frame(&self.pending_raw) {
                            Ok(msg) => messages.push(msg),
                            Err(err) => {
                                self.malformed_frames = self.malformed_frames.saturating_add(1);
                                warn!(error = %err, "dropping invalid tmux-wrapped OXSSH1 frame");
                            }
                        }
                        self.reset_discard();
                    } else {
                        self.flush_to_clean(clean);
                    }
                } else if self.dcs_confirmed_oxssh {
                    // Corrupted ESC inside a confirmed OXSSH tmux frame.
                    self.malformed_frames = self.malformed_frames.saturating_add(1);
                    warn!("aborting malformed tmux-wrapped OXSSH1 frame");
                    self.reset_discard();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                } else {
                    self.flush_to_clean(clean);
                    self.step(byte, clean, messages);
                }
            }
            ParserState::DcsOversizedDrain => {
                if byte == 0x1b {
                    self.state = ParserState::DcsOversizedDrainEsc;
                }
            }
            ParserState::DcsOversizedDrainEsc => {
                if byte == 0x1b {
                    self.state = ParserState::DcsOversizedDrain;
                } else if byte == b'\\' {
                    self.reset_discard();
                } else {
                    self.reset_discard();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                }
            }
        }
    }
}
