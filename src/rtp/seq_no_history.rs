use std::collections::{HashMap, VecDeque};

use super::{SeqNo, SeqNoWindow, Ssrc};

/// Maximum number of SSRCs retained unless more are kept by a caller predicate.
pub(crate) const MAX_SEQ_NO_HISTORY: usize = 1024;

#[derive(Debug)]
struct Entry {
    window: SeqNoWindow,
    used: bool,
}

/// Bounded per-SSRC sequence number history and replay window.
///
/// Tracks the highest sequence number and replay window for up to
/// [`MAX_SEQ_NO_HISTORY`] SSRCs using second-chance (clock) eviction, while
/// allowing callers to pin active SSRCs via [`Self::trim`].
#[derive(Debug, Default)]
pub(crate) struct SeqNoHistory {
    entries: HashMap<Ssrc, Entry>,
    order: VecDeque<Ssrc>,
}

impl SeqNoHistory {
    pub fn get(&self, ssrc: &Ssrc) -> Option<&SeqNoWindow> {
        self.entries.get(ssrc).map(|e| &e.window)
    }

    pub fn accepts(&self, ssrc: Ssrc, seq_no: SeqNo) -> bool {
        self.entries
            .get(&ssrc)
            .is_none_or(|e| e.window.accepts(seq_no))
    }

    /// Records a receipt and returns whether `ssrc` was newly inserted.
    ///
    /// Call [`Self::trim`] afterwards to keep the history bounded.
    pub fn update(&mut self, ssrc: Ssrc, seq_no: SeqNo) -> bool {
        if let Some(entry) = self.entries.get_mut(&ssrc) {
            entry.window.update(seq_no);
            entry.used = true;
            return false;
        }

        self.entries.insert(
            ssrc,
            Entry {
                window: SeqNoWindow::new(seq_no),
                used: false,
            },
        );
        self.order.push_back(ssrc);
        true
    }

    pub fn is_over_cap(&self) -> bool {
        self.entries.len() > MAX_SEQ_NO_HISTORY
    }

    /// Evicts entries until at most [`MAX_SEQ_NO_HISTORY`] remain.
    ///
    /// Entries for which `in_use` returns `true` are kept, even if that leaves more.
    /// Recently updated entries receive a second chance before eviction.
    pub fn trim(&mut self, in_use: impl Fn(Ssrc) -> bool) {
        let mut pinned = 0;

        while self.entries.len() > MAX_SEQ_NO_HISTORY && pinned < self.order.len() {
            let Some(ssrc) = self.order.pop_front() else {
                break;
            };

            if in_use(ssrc) {
                self.order.push_back(ssrc);
                pinned += 1;
                continue;
            }

            let give_second_chance = self
                .entries
                .get_mut(&ssrc)
                .is_some_and(|e| std::mem::replace(&mut e.used, false));

            if give_second_chance {
                self.order.push_back(ssrc);
                pinned = 0;
            } else {
                self.entries.remove(&ssrc);
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn max_seq(history: &SeqNoHistory, ssrc: u32) -> Option<SeqNo> {
        history.get(&ssrc.into()).map(|w| w.max_seq())
    }

    #[test]
    fn forgets_the_earliest_ssrcs() {
        let mut history = SeqNoHistory::default();
        for ssrc in 0..10_000_u32 {
            history.update(ssrc.into(), u64::from(ssrc).into());
            history.trim(|_| false);
        }

        assert_eq!(history.len(), MAX_SEQ_NO_HISTORY);
        for ssrc in 0..(10_000 - MAX_SEQ_NO_HISTORY as u32) {
            assert_eq!(max_seq(&history, ssrc), None);
        }
        for ssrc in (10_000 - MAX_SEQ_NO_HISTORY as u32)..10_000 {
            assert_eq!(max_seq(&history, ssrc), Some(u64::from(ssrc).into()));
        }
    }

    #[test]
    fn keeps_recently_used_ssrcs_under_churn() {
        let mut history = SeqNoHistory::default();
        let active: Ssrc = 1_u32.into();
        history.update(active, 10_u64.into());

        for i in 0..10_000_u32 {
            history.update((1_000 + i).into(), 1_u64.into());
            history.update(active, u64::from(11 + i).into());
            history.trim(|_| false);
        }

        assert_eq!(history.len(), MAX_SEQ_NO_HISTORY);
        assert_eq!(max_seq(&history, 1), Some(10_010_u64.into()));
    }

    #[test]
    fn keeps_in_use_ssrcs_through_churn() {
        let mut history = SeqNoHistory::default();
        let main: Ssrc = 1_u32.into();
        let rtx: Ssrc = 2_u32.into();
        let in_use = |ssrc| ssrc == main || ssrc == rtx;

        // Cross a rollover on the SSRCs in use before and during the churn.
        history.update(main, 70_000_u64.into());
        history.update(rtx, 80_000_u64.into());

        for i in 0..10_000_u32 {
            history.update((100 + i).into(), u64::from(i).into());
            history.trim(in_use);
        }

        assert_eq!(history.len(), MAX_SEQ_NO_HISTORY);
        assert_eq!(max_seq(&history, 1), Some(70_000_u64.into()));
        assert_eq!(max_seq(&history, 2), Some(80_000_u64.into()));
    }

    #[test]
    fn keeps_more_than_cap_when_all_are_in_use() {
        let mut history = SeqNoHistory::default();
        let total = MAX_SEQ_NO_HISTORY + 50;
        for ssrc in 0..total as u32 {
            history.update(ssrc.into(), u64::from(ssrc).into());
            history.trim(|_| true);
        }

        assert_eq!(history.len(), total);
        for ssrc in 0..total as u32 {
            assert_eq!(max_seq(&history, ssrc), Some(u64::from(ssrc).into()));
        }
    }

    #[test]
    fn update_reports_whether_ssrc_was_inserted() {
        let mut history = SeqNoHistory::default();
        assert!(history.update(1_u32.into(), 10_u64.into()));
        assert!(!history.update(1_u32.into(), 11_u64.into()));
        assert!(history.update(2_u32.into(), 20_u64.into()));
    }

    #[test]
    fn trim_does_not_rescan_verified_pinned_entries_after_eviction() {
        use std::cell::Cell;

        let mut history = SeqNoHistory::default();
        let pinned_count = MAX_SEQ_NO_HISTORY + 10;
        for ssrc in 0..pinned_count as u32 {
            history.update(ssrc.into(), u64::from(ssrc).into());
        }
        let unpinned: Ssrc = 99_999_u32.into();
        history.update(unpinned, 1_u64.into());

        let probes = Cell::new(0usize);
        history.trim(|ssrc| {
            probes.set(probes.get() + 1);
            ssrc != unpinned
        });

        assert_eq!(history.len(), pinned_count);
        assert_eq!(max_seq(&history, 99_999), None);
        // Exactly one pass over the pinned entries plus the evicted entry (no second pass).
        assert_eq!(probes.get(), pinned_count + 1);
    }
}
