use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::Reason;
use crate::pacer::PacerReason;
use crate::rtp_::{MidRid, Ssrc};
use crate::util::already_happened;

/// A null pacer that doesn't pace.
#[derive(Debug)]
pub struct NullPacer {
    /// Active streams indexed by SSRC. Every key in `queues` appears once in `ring`;
    /// a `packet_count` of `0` marks a lazily removed entry reaped by `poll_queue`.
    queues: HashMap<Ssrc, ActiveQueue>,
    /// Round-robin queue of SSRCs present in `queues`.
    ring: VecDeque<Ssrc>,
    /// Time of the last timeout update, used if a poll sends nothing.
    last_now: Instant,
    /// Set when `poll_queue` hands out a stream that `register_send` never confirms:
    /// the stream had nothing to send after all, so its count must be refreshed.
    unsent: Option<(Instant, Ssrc)>,
}

#[derive(Debug)]
struct ActiveQueue {
    midrid: MidRid,
    packet_count: u32,
}

impl Default for NullPacer {
    fn default() -> Self {
        Self {
            queues: HashMap::new(),
            ring: VecDeque::new(),
            last_now: already_happened(),
            unsent: None,
        }
    }
}

impl NullPacer {
    pub fn poll_timeout(&self) -> (Option<Instant>, Reason) {
        // Only a poll that sent nothing needs a fresh snapshot: other queued packets go
        // out on the next poll. New media requests a timeout, and receiving a NACK
        // refreshes the snapshot through Rtc::handle_input before polling resumes.
        let at = self.unsent.map(|(at, _)| at);
        (at, Reason::Pacer(PacerReason::Handle))
    }

    /// Start a timeout refresh and return any SSRC whose prior poll went unsent.
    pub fn begin_timeout(&mut self, now: Instant) -> Option<Ssrc> {
        self.last_now = now;
        self.unsent.take().map(|(_, ssrc)| ssrc)
    }

    /// Update the active packet count for a single stream.
    pub fn update_queue(&mut self, ssrc: Ssrc, midrid: MidRid, packet_count: u32) {
        if packet_count == 0 {
            if let Some(entry) = self.queues.get_mut(&ssrc) {
                entry.packet_count = 0;
            }
            return;
        }
        match self.queues.entry(ssrc) {
            Entry::Occupied(mut e) => {
                let q = e.get_mut();
                q.midrid = midrid;
                q.packet_count = packet_count;
            }
            Entry::Vacant(e) => {
                e.insert(ActiveQueue {
                    midrid,
                    packet_count,
                });
                self.ring.push_back(ssrc);
            }
        }
    }

    pub fn poll_queue(&mut self) -> Option<(Ssrc, MidRid)> {
        while let Some(ssrc) = self.ring.pop_front() {
            let Entry::Occupied(mut e) = self.queues.entry(ssrc) else {
                continue;
            };
            if e.get().packet_count == 0 {
                e.remove();
                continue;
            }
            let midrid = e.get().midrid;
            if e.get().packet_count > 1 {
                e.get_mut().packet_count -= 1;
                self.ring.push_back(ssrc);
            } else {
                e.remove();
            }
            self.unsent = Some((self.last_now, ssrc));
            return Some((ssrc, midrid));
        }
        None
    }

    pub fn register_send(&mut self) {
        self.unsent = None;
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn drains_every_queue_without_another_timeout() {
        let now = Instant::now();
        let mut pacer = NullPacer::default();
        pacer.begin_timeout(now);
        pacer.update_queue(1.into(), MidRid("a".into(), None), 2);
        pacer.update_queue(2.into(), MidRid("b".into(), None), 1);
        pacer.update_queue(3.into(), MidRid("c".into(), None), 0);

        let mut sent = vec![];
        for _ in 0..3 {
            let (_, midrid) = pacer.poll_queue().expect("queued packet");
            pacer.register_send();
            assert_eq!(pacer.poll_timeout().0, None, "no timeout between sends");
            sent.push(midrid.mid().to_string());
        }
        assert_eq!(sent, ["a", "b", "a"]);
        assert_eq!(pacer.poll_queue(), None);
        assert_eq!(pacer.poll_timeout().0, None, "no timeout after draining");
    }

    #[test]
    fn unsent_poll_asks_for_a_fresh_snapshot() {
        let now = Instant::now();
        let mut pacer = NullPacer::default();
        pacer.begin_timeout(now);
        pacer.update_queue(1.into(), MidRid("a".into(), None), 1);
        pacer.update_queue(2.into(), MidRid("b".into(), None), 1);

        assert_eq!(
            pacer.poll_queue(),
            Some((1.into(), MidRid("a".into(), None)))
        );
        assert_eq!(pacer.poll_timeout().0, Some(now), "stream sent nothing");

        // Next timeout surfaces stream 1 as stale; refreshing it to 0 leaves stream 2 ready.
        assert_eq!(pacer.begin_timeout(now), Some(1.into()));
        pacer.update_queue(1.into(), MidRid("a".into(), None), 0);
        assert_eq!(pacer.poll_timeout().0, None);
        assert_eq!(
            pacer.poll_queue(),
            Some((2.into(), MidRid("b".into(), None)))
        );
        pacer.register_send();
        assert_eq!(pacer.poll_queue(), None);
        assert_eq!(pacer.poll_timeout().0, None);
    }

    #[test]
    fn emptying_stream_removes_it_from_ring() {
        let now = Instant::now();
        let mut pacer = NullPacer::default();
        pacer.begin_timeout(now);
        pacer.update_queue(1.into(), MidRid("a".into(), None), 2);
        pacer.update_queue(2.into(), MidRid("b".into(), None), 1);
        pacer.update_queue(1.into(), MidRid("a".into(), None), 0);

        assert_eq!(
            pacer.poll_queue(),
            Some((2.into(), MidRid("b".into(), None)))
        );
        pacer.register_send();
        assert_eq!(pacer.poll_queue(), None);
        assert!(pacer.queues.is_empty());
        assert!(pacer.ring.is_empty());
    }

    #[test]
    fn zeroing_and_reactivating_before_poll_does_not_duplicate() {
        let now = Instant::now();
        let mut pacer = NullPacer::default();
        pacer.begin_timeout(now);
        pacer.update_queue(1.into(), MidRid("a".into(), None), 2);
        pacer.update_queue(2.into(), MidRid("b".into(), None), 1);
        pacer.update_queue(1.into(), MidRid("a".into(), None), 0);
        pacer.update_queue(1.into(), MidRid("a".into(), None), 1);

        assert_eq!(pacer.ring.len(), 2);
        assert_eq!(
            pacer.poll_queue(),
            Some((1.into(), MidRid("a".into(), None)))
        );
        pacer.register_send();
        assert_eq!(
            pacer.poll_queue(),
            Some((2.into(), MidRid("b".into(), None)))
        );
        pacer.register_send();
        assert_eq!(pacer.poll_queue(), None);
        assert!(pacer.queues.is_empty());
    }
}
