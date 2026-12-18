use super::*;

impl Default for PendingCompressed {
    fn default() -> Self {
        Self::Ram(RamExtents::default())
    }
}

impl PendingCompressed {
    pub(super) fn ram_bytes(&self) -> u64 {
        match self {
            Self::Ram(ram) => ram.total_bytes(),
            Self::Disk { .. } => 0,
        }
    }

    pub(super) fn disk_bytes(&self) -> u64 {
        match self {
            Self::Ram(_) => 0,
            Self::Disk { backing, .. } => backing.accounted_bytes,
        }
    }

    pub(super) fn has_unconsumed(&self, cursor: u64) -> bool {
        match self {
            Self::Ram(ram) => ram.total_bytes() > 0,
            Self::Disk { ranges, .. } => ranges.max_end() > cursor,
        }
    }

    pub(super) fn clear(&mut self) -> (u64, u64) {
        let old_ram = self.ram_bytes();
        let old_disk = self.disk_bytes();
        *self = Self::Ram(RamExtents::default());
        (old_ram, old_disk)
    }
}
