//! O(1) idle-channel bookkeeping for [`super::RtcSctp`].

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use sctp_proto::Association;

/// Tracks active/dirty SCTP stream IDs so polling and timeout handling skip idle channels.
#[derive(Debug, Default)]
pub(crate) struct SctpPending {
    /// Conservative sticky flag: false only after `do_poll()` drains to `None`.
    needs_poll: bool,
    /// FIFO queue of stream IDs with pending work (open, close, threshold, readable data).
    pending_ids: VecDeque<u16>,
    /// O(1) deduplication set mirroring `pending_ids`.
    pending_set: HashSet<u16>,
    /// Stream IDs in `AwaitOpen` waiting to retry a blocked RFC 6525 reset handshake.
    retry_open_ids: HashSet<u16>,
    /// Next wakeup deadline while `retry_open_ids` is non-empty.
    next_retry_at: Option<Instant>,
    /// Unique stream IDs that have had bytes written and may still hold buffered data.
    buffered_ids: HashSet<u16>,
    /// Timed (`MaxPacketLifetime`) stream IDs with potentially unacknowledged data whose
    /// expiry is driven by `Association::poll_transmit(now)` rather than association timers.
    timed_buffered_ids: HashSet<u16>,
    /// Latest lifetime expiry for zero-length timed writes (which add 0 to `buffered_amount`).
    empty_timed_until: Option<Instant>,
    /// Whether any entry in `entries` is `Closed` and needs compaction.
    has_closed_entries: bool,
}

impl SctpPending {
    pub(crate) fn needs_poll(&self) -> bool {
        self.needs_poll
    }

    pub(crate) fn mark_needs_poll(&mut self) {
        self.needs_poll = true;
    }

    pub(crate) fn mark_pending(&mut self, id: u16) {
        if self.pending_set.insert(id) {
            self.pending_ids.push_back(id);
        }
        self.needs_poll = true;
    }

    pub(crate) fn pop_pending(&mut self) -> Option<u16> {
        let id = self.pending_ids.pop_front()?;
        self.pending_set.remove(&id);
        Some(id)
    }

    pub(crate) fn mark_buffered(&mut self, id: u16) {
        self.buffered_ids.insert(id);
    }

    pub(crate) fn mark_timed_write(
        &mut self,
        id: u16,
        empty: bool,
        now: Instant,
        lifetime: Duration,
    ) {
        if empty {
            let until = now + lifetime;
            self.empty_timed_until =
                Some(self.empty_timed_until.map_or(until, |cur| cur.max(until)));
        } else {
            self.timed_buffered_ids.insert(id);
        }
    }

    pub(crate) fn buffered_total(&mut self, assoc: &mut Association) -> usize {
        let mut total = 0usize;
        self.buffered_ids.retain(|&id| {
            let amount = assoc
                .stream(id)
                .ok()
                .and_then(|s| s.buffered_amount().ok())
                .unwrap_or(0);
            if amount > 0 {
                total += amount;
                true
            } else {
                false
            }
        });
        total
    }

    pub(crate) fn has_timed_data(&mut self, assoc: &mut Association) -> bool {
        if !self.timed_buffered_ids.is_empty() {
            self.timed_buffered_ids.retain(|&id| {
                assoc
                    .stream(id)
                    .ok()
                    .and_then(|s| s.buffered_amount().ok())
                    .unwrap_or(0)
                    > 0
            });
        }
        !self.timed_buffered_ids.is_empty() || self.empty_timed_until.is_some()
    }

    pub(crate) fn on_poll_drained(&mut self, now: Instant) {
        self.needs_poll = false;
        if self.empty_timed_until.is_some_and(|until| now >= until) {
            self.empty_timed_until = None;
        }
    }

    pub(crate) fn enqueue_retry_open(&mut self, id: u16, now: Instant, interval: Duration) {
        self.retry_open_ids.insert(id);
        if self.next_retry_at.is_none() {
            self.next_retry_at = Some(now + interval);
        }
    }

    pub(crate) fn clear_retry_open(&mut self, id: u16) {
        if self.retry_open_ids.remove(&id) && self.retry_open_ids.is_empty() {
            self.next_retry_at = None;
        }
    }

    pub(crate) fn clear_all_retries(&mut self) {
        self.retry_open_ids.clear();
        self.next_retry_at = None;
    }

    pub(crate) fn requeue_retry_open(&mut self, id: u16) {
        if self.retry_open_ids.contains(&id) {
            self.mark_pending(id);
        }
    }

    pub(crate) fn requeue_all_retry_opens(&mut self) {
        if self.retry_open_ids.is_empty() {
            return;
        }
        for &id in &self.retry_open_ids {
            if self.pending_set.insert(id) {
                self.pending_ids.push_back(id);
            }
        }
        self.needs_poll = true;
    }

    pub(crate) fn next_retry_at(&self) -> Option<Instant> {
        self.next_retry_at
    }

    pub(crate) fn retry_due(&self, now: Instant) -> bool {
        self.next_retry_at.is_some_and(|t| now >= t)
    }

    pub(crate) fn advance_retry_deadline(&mut self, now: Instant, interval: Duration) {
        self.next_retry_at = (!self.retry_open_ids.is_empty()).then_some(now + interval);
        self.requeue_all_retry_opens();
    }

    pub(crate) fn on_close(&mut self, id: u16) {
        self.has_closed_entries = true;
        self.clear_retry_open(id);
    }

    pub(crate) fn take_has_closed_entries(&mut self) -> bool {
        std::mem::take(&mut self.has_closed_entries)
    }
}
