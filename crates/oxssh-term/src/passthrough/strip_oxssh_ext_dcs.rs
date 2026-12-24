use super::strip_oxssh_ext::{MAX_FRAME_BYTES, OxsshExtStripper, StripState};

impl OxsshExtStripper {
    pub(super) fn step_dcs_body(&mut self, byte: u8, out: &mut Vec<u8>) {
        if self.pending_raw.len() + 1 >= MAX_FRAME_BYTES {
            if self.dcs_confirmed {
                self.pending_raw.clear();
                self.dcs_inner.clear();
                self.state = if byte == 0x1b {
                    StripState::DcsDrainEsc
                } else {
                    StripState::DcsDrain
                };
            } else {
                self.enter_dcs_pass(out);
                self.step(byte, out);
            }
            return;
        }
        self.pending_raw.push(byte);
        if byte == 0x1b {
            self.state = StripState::DcsEsc;
        } else {
            self.dcs_inner.push(byte);
            self.classify_dcs(out);
        }
    }

    pub(super) fn step_dcs_esc(&mut self, byte: u8, out: &mut Vec<u8>) {
        if byte == 0x1b {
            if self.pending_raw.len() + 1 >= MAX_FRAME_BYTES {
                if self.dcs_confirmed {
                    self.pending_raw.clear();
                    self.dcs_inner.clear();
                    self.state = StripState::DcsDrainAfterEsc;
                } else {
                    self.enter_dcs_pass(out);
                    out.push(0x1b);
                }
                return;
            }
            self.pending_raw.push(0x1b);
            self.dcs_inner.push(0x1b);
            self.state = StripState::DcsBody;
            self.classify_dcs(out);
        } else if byte == b'\\' {
            self.pending_raw.push(b'\\');
            if self.dcs_confirmed {
                self.reset();
            } else {
                self.flush_to(out);
            }
        } else if self.dcs_confirmed {
            self.abort_reprocess_esc(byte, out);
        } else {
            self.enter_dcs_pass(out);
            self.step(byte, out);
        }
    }
}
