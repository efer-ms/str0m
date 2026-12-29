use std::collections::HashMap;
use std::time::Instant;

use super::{StreamTx, Streams};
use crate::media::MID_PROBE;
use crate::pacer::QueueState;
use crate::rtp_::{Mid, MidRid, Pt, Ssrc};

/// Dirty SSRCs in first-mutation order, including removals awaiting a pacer update.
#[derive(Debug, Default)]
pub(super) struct DirtyTx {
    pending: Vec<Ssrc>,
    pacer_initialized: bool,
}

impl DirtyTx {
    pub(super) fn mark(&mut self, ssrc: Ssrc, stream: &mut StreamTx) {
        if !stream.dirty {
            stream.dirty = true;
            self.pending.push(ssrc);
        }
    }

    pub(super) fn removed(&mut self, ssrc: Ssrc) {
        if self.pacer_initialized {
            self.pending.push(ssrc);
        } else {
            // Before the first snapshot the pacer has no queue to remove.
            self.pending.retain(|&id| id != ssrc);
        }
    }

    pub(super) fn remove_by_mid(&mut self, streams: &mut HashMap<Ssrc, StreamTx>, mid: Mid) {
        streams.retain(|&ssrc, stream| {
            let keep = stream.mid() != mid;
            if !keep && self.pacer_initialized {
                self.pending.push(ssrc);
            }
            keep
        });
        if !self.pacer_initialized {
            self.pending.retain(|id| streams.contains_key(id));
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Ssrc> {
        self.pending.iter()
    }

    pub(super) fn clear(&mut self, streams: &mut HashMap<Ssrc, StreamTx>) {
        self.drain(streams, None, |_, _| {});
    }

    fn drain(
        &mut self,
        streams: &mut HashMap<Ssrc, StreamTx>,
        extra_ssrc: Option<Ssrc>,
        mut on_stream: impl FnMut(Ssrc, Option<&mut StreamTx>),
    ) {
        self.pacer_initialized = true;
        let pending = self.pending.drain(..).filter(|s| Some(*s) != extra_ssrc);
        for ssrc in extra_ssrc.into_iter().chain(pending) {
            let mut stream = streams.get_mut(&ssrc);
            if let Some(stream) = &mut stream {
                stream.dirty = false;
            }
            on_stream(ssrc, stream);
        }
    }
}

impl Streams {
    pub(crate) fn update_dirty_tx_queue_states(
        &mut self,
        now: Instant,
        probe_active: bool,
        mut can_probe: impl FnMut(Mid, Pt) -> bool,
        mut on_state: impl FnMut(Ssrc, Option<QueueState>),
    ) {
        self.dirty_tx
            .drain(&mut self.streams_tx, None, |ssrc, stream| {
                let Some(stream) = stream else {
                    on_state(ssrc, None);
                    return;
                };
                let mut queue = stream.queue_state(now);
                if probe_active && queue.use_for_padding {
                    queue.use_for_padding = stream
                        .padding_pt()
                        .is_some_and(|pt| can_probe(stream.mid(), pt));
                }
                on_state(ssrc, Some(queue));
            });
    }

    pub(crate) fn probe_queue_state(&mut self, now: Instant, use_for_padding: bool) -> QueueState {
        let mut queue = self.probe_tx.queue_state(now);
        queue.midrid = MidRid(MID_PROBE, None);
        queue.use_for_padding = use_for_padding;
        queue
    }

    pub(crate) fn stream_tx_for_padding(
        &mut self,
        ssrc: Option<Ssrc>,
        midrid: MidRid,
    ) -> Option<&mut StreamTx> {
        match ssrc {
            Some(ssrc) => self.stream_tx(&ssrc),
            None => self.stream_tx_by_midrid(midrid),
        }
    }

    pub(crate) fn update_dirty_tx_states(
        &mut self,
        now: Instant,
        extra_ssrc: Option<Ssrc>,
        mut on_state: impl FnMut(Ssrc, MidRid, u32),
    ) {
        self.dirty_tx
            .drain(&mut self.streams_tx, extra_ssrc, |ssrc, stream| {
                let Some(stream) = stream else {
                    on_state(ssrc, MidRid("".into(), None), 0);
                    return;
                };
                let state = stream.queue_state(now);
                on_state(ssrc, state.midrid, state.snapshot.packet_count);
            });
    }

    #[cfg(test)]
    pub(crate) fn pending_tx_count(&self) -> usize {
        self.dirty_tx.pending.len()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::time::Duration;

    #[test]
    fn dirty_tx_preserves_mutation_and_removal_order() {
        let now = Instant::now();
        let mut streams = Streams::new(false, 1200, Duration::from_secs(1));
        let midrid = MidRid("a".into(), None);
        let other = MidRid("b".into(), None);
        streams.declare_stream_tx(1.into(), None, midrid);
        streams.declare_stream_tx(2.into(), None, midrid);
        streams.declare_stream_tx(3.into(), None, other);
        streams.send_queue_states(now, |_, _| true).count();

        streams.stream_tx(&1.into()).unwrap();
        streams.stream_tx_by_midrid(other).unwrap();
        streams.reset_buffers_tx(midrid.mid());
        streams.reset_send_buffers();
        streams.remove_stream_tx(1.into());
        streams.declare_stream_tx(1.into(), None, midrid);
        streams.remove_streams_by_mid(midrid.mid());

        let mut updates = Vec::new();
        streams.update_dirty_tx_queue_states(
            now,
            false,
            |_, _| true,
            |s, q| {
                updates.push((s, q.is_some()));
            },
        );
        assert_eq!(
            &updates[..5],
            &[
                (1.into(), false),
                (3.into(), true),
                (2.into(), false),
                (1.into(), false),
                (1.into(), false),
            ]
        );
        updates[5..].sort_by_key(|(ssrc, _)| **ssrc);
        assert_eq!(&updates[5..], &[(1.into(), false), (2.into(), false)]);
        assert_eq!(streams.dirty_tx.iter().count(), 0);

        streams.stream_tx(&3.into()).unwrap();
        streams.update_dirty_tx_states(now, Some(3.into()), |s, _, _| {
            assert_eq!(s, 3.into());
        });
        assert_eq!(streams.dirty_tx.iter().count(), 0);
    }

    #[test]
    fn dirty_tx_remarking_after_partial_full_snapshot_is_not_lost() {
        let now = Instant::now();
        let mut streams = Streams::new(false, 1200, Duration::from_secs(1));
        let midrid = MidRid("a".into(), None);
        streams.declare_stream_tx(1.into(), None, midrid);
        streams.declare_stream_tx(2.into(), None, midrid);
        streams
            .send_queue_states_with_ssrc(now, |_, _| true)
            .next()
            .unwrap();

        streams.stream_tx(&1.into()).unwrap();
        streams.stream_tx(&2.into()).unwrap();
        let mut updated = Vec::new();
        streams.update_dirty_tx_states(now, Some(1.into()), |s, _, _| updated.push(s));
        assert_eq!(updated, vec![1.into(), 2.into()]);

        streams.stream_tx(&2.into()).unwrap();
        let mut updated = Vec::new();
        streams.update_dirty_tx_states(now, None, |s, _, _| updated.push(s));
        assert_eq!(updated, vec![2.into()]);
    }
}
