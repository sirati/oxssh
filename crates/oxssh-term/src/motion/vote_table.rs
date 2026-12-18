use super::*;

impl VoteTable {
    pub(super) fn new() -> Self {
        Self {
            votes: vec![VoteSlot::default(); VOTE_SIZE],
            vote_epoch: 1,
            vote_keys: Vec::with_capacity(256),
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        self.vote_epoch = self.vote_epoch.wrapping_add(1);
        if self.vote_epoch == 0 {
            for s in &mut self.votes {
                s.epoch = 0;
            }
            self.vote_epoch = 1;
        }
        self.vote_keys.clear();
    }

    #[inline]
    pub(super) fn add_weighted(&mut self, dx: i16, dy: i16, weight: u32) {
        let packed = ((dx as u16 as u32) << 16) | (dy as u16 as u32);
        let mut idx = (packed.wrapping_mul(0x9e37_79b1) >> 21) as usize & VOTE_MASK;
        for _ in 0..16 {
            let slot = &mut self.votes[idx];
            if slot.epoch != self.vote_epoch {
                slot.epoch = self.vote_epoch;
                slot.dx = dx;
                slot.dy = dy;
                slot.count = weight;
                self.vote_keys.push(idx);
                return;
            }
            if slot.dx == dx && slot.dy == dy {
                slot.count = slot.count.saturating_add(weight);
                return;
            }
            idx = (idx + 1) & VOTE_MASK;
        }
    }
}
