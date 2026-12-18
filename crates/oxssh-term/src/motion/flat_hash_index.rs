use super::*;

impl FlatHashIndex {
    pub(super) fn new() -> Self {
        Self {
            slots: vec![FlatBucket::default(); TABLE_SIZE],
            epoch: 1,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            for s in &mut self.slots {
                s.epoch = 0;
            }
            self.epoch = 1;
        }
    }

    #[inline]
    pub(super) fn insert_idx(&mut self, key: u64, linear_idx: u16) {
        let mut idx = (key as usize) & TABLE_MASK;
        let tag = (key >> 32) as u32;
        for _ in 0..12 {
            let slot = &mut self.slots[idx];
            if slot.epoch != self.epoch {
                slot.epoch = self.epoch;
                slot.tag = tag;
                slot.len = 1;
                slot.overflowed = 0;
                slot.coords[0] = linear_idx;
                return;
            }
            if slot.tag == tag {
                if slot.overflowed == 0 {
                    let l = usize::from(slot.len);
                    if l < SOTA_BUCKET_CAP {
                        slot.coords[l] = linear_idx;
                        slot.len += 1;
                    } else {
                        slot.overflowed = 1;
                    }
                }
                return;
            }
            idx = (idx + 1) & TABLE_MASK;
        }
    }

    #[inline]
    pub(super) fn get(&self, key: u64) -> Option<&[u16]> {
        let mut idx = (key as usize) & TABLE_MASK;
        let tag = (key >> 32) as u32;
        for _ in 0..12 {
            let slot = &self.slots[idx];
            if slot.epoch != self.epoch {
                return None;
            }
            if slot.tag == tag {
                if slot.overflowed != 0 {
                    return None;
                }
                return Some(&slot.coords[..usize::from(slot.len)]);
            }
            idx = (idx + 1) & TABLE_MASK;
        }
        None
    }
}
