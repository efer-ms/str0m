//! Incremental active/padding `QueueState` frontier for [`super::Streams`].
//!
//! Keeps [`super::Streams::send_queue_states`] O(dirty + active) so unmodified
//! `NullPacer` and `LeakyBucketPacer` only see non-empty queues plus at most one
//! best padding-eligible queue, instead of scanning all N transmit streams on
//! every timeout.

use std::collections::HashMap;
use std::time::Instant;

use crate::pacer::QueueState;
use crate::rtp_::{Mid, Pt, Ssrc};

use super::send::StreamTx;

/// Incremental cache of non-empty and padding-eligible transmit queue states.
#[derive(Debug, Default)]
pub(crate) struct TxQueues {
    /// Outgoing streams mutably accessed since the last snapshot.
    dirty: Vec<Ssrc>,
    /// Active (non-empty) transmit queues (`packet_count > 0`) stored densely so
    /// iteration stays O(active) even after a transient multi-stream burst.
    active: Vec<(Ssrc, QueueState)>,
    active_index: HashMap<Ssrc, usize>,
    /// Media transmit queues eligible for padding (`use_for_padding == true`).
    padding: HashMap<Ssrc, QueueState>,
    /// Lazily cached entry in `padding` with the largest `last_emitted` (`None` = dirty).
    best_padding: Option<Option<(Ssrc, QueueState)>>,
    /// Whether the last refresh evaluated `use_for_padding` under active probing.
    last_probe_active: bool,
    /// Set when media/SDP eligibility changes while probing might be active.
    probe_eligibility_dirty: bool,
}

impl TxQueues {
    pub(crate) fn mark_dirty(&mut self, ssrc: Ssrc, stream: &mut StreamTx) {
        if stream.mark_dirty() {
            self.dirty.push(ssrc);
        }
    }

    pub(crate) fn dirty_ssrcs(&self) -> &[Ssrc] {
        &self.dirty
    }

    pub(crate) fn remove(&mut self, ssrc: Ssrc) {
        self.remove_active(ssrc);
        self.remove_padding(ssrc);
    }

    pub(crate) fn invalidate_probe_eligibility(&mut self) {
        self.probe_eligibility_dirty = true;
    }

    pub(crate) fn has_media_padding(&self) -> bool {
        !self.padding.is_empty()
    }

    pub(crate) fn refresh(
        &mut self,
        now: Instant,
        streams_tx: &mut HashMap<Ssrc, StreamTx>,
        probe_active: bool,
        mut can_probe: impl FnMut(Mid, Pt) -> bool,
    ) {
        let need_rebuild = probe_active != self.last_probe_active
            || (probe_active && self.probe_eligibility_dirty);

        if need_rebuild {
            self.dirty.clear();
            self.active.clear();
            self.active_index.clear();
            self.padding.clear();
            self.best_padding = Some(None);
            self.last_probe_active = probe_active;
            self.probe_eligibility_dirty = false;

            for (&ssrc, stream) in streams_tx.iter_mut() {
                stream.clear_dirty();
                let queue = snapshot_stream(stream, now, probe_active, &mut can_probe);
                self.update_entry(ssrc, queue);
            }
            return;
        }

        self.probe_eligibility_dirty = false;

        while let Some(ssrc) = self.dirty.pop() {
            let Some(stream) = streams_tx.get_mut(&ssrc) else {
                self.remove(ssrc);
                continue;
            };
            stream.clear_dirty();
            let queue = snapshot_stream(stream, now, probe_active, &mut can_probe);
            self.update_entry(ssrc, queue);
        }
    }

    pub(crate) fn iter(
        &mut self,
        probe_queue: Option<QueueState>,
    ) -> impl Iterator<Item = QueueState> + use<'_> {
        let best_extra = self
            .best_padding_entry()
            .filter(|(ssrc, _)| !self.active_index.contains_key(ssrc))
            .map(|(_, queue)| queue);

        self.active
            .iter()
            .map(|&(_, queue)| queue)
            .chain(best_extra)
            .chain(probe_queue)
    }

    fn update_entry(&mut self, ssrc: Ssrc, queue: QueueState) {
        if queue.snapshot.packet_count > 0 {
            self.upsert_active(ssrc, queue);
        } else {
            self.remove_active(ssrc);
        }

        if queue.use_for_padding {
            let emitted = queue.snapshot.last_emitted;
            self.padding.insert(ssrc, queue);
            if let Some(best) = self.best_padding {
                self.best_padding = match best {
                    None => Some(Some((ssrc, queue))),
                    Some((bk, bq)) if bk == ssrc && emitted >= bq.snapshot.last_emitted => {
                        Some(Some((ssrc, queue)))
                    }
                    Some((bk, _)) if bk == ssrc => None,
                    Some((_, bq)) if emitted > bq.snapshot.last_emitted => {
                        Some(Some((ssrc, queue)))
                    }
                    other => Some(other),
                };
            }
        } else {
            self.remove_padding(ssrc);
        }
    }

    fn upsert_active(&mut self, ssrc: Ssrc, queue: QueueState) {
        if let Some(&idx) = self.active_index.get(&ssrc) {
            self.active[idx].1 = queue;
        } else {
            let idx = self.active.len();
            self.active.push((ssrc, queue));
            self.active_index.insert(ssrc, idx);
        }
    }

    fn remove_active(&mut self, ssrc: Ssrc) {
        let Some(idx) = self.active_index.remove(&ssrc) else {
            return;
        };
        self.active.swap_remove(idx);
        if let Some(&(moved_ssrc, _)) = self.active.get(idx) {
            self.active_index.insert(moved_ssrc, idx);
        }
    }

    fn remove_padding(&mut self, ssrc: Ssrc) {
        if self.padding.remove(&ssrc).is_none() {
            return;
        }
        if matches!(self.best_padding, Some(Some((bk, _))) if bk == ssrc) {
            self.best_padding = None;
        }
    }

    fn best_padding_entry(&mut self) -> Option<(Ssrc, QueueState)> {
        if let Some(cached) = self.best_padding {
            return cached;
        }
        let best = self
            .padding
            .iter()
            .max_by_key(|(_, q)| q.snapshot.last_emitted)
            .map(|(&ssrc, &q)| (ssrc, q));
        self.best_padding = Some(best);
        best
    }
}

fn snapshot_stream(
    stream: &mut StreamTx,
    now: Instant,
    probe_active: bool,
    can_probe: &mut impl FnMut(Mid, Pt) -> bool,
) -> QueueState {
    let mut queue = stream.queue_state(now);
    if probe_active && queue.use_for_padding {
        // Only negotiated feedback sources can provide probe padding.
        // Ordinary padding keeps its existing eligibility.
        queue.use_for_padding = stream
            .padding_pt()
            .is_some_and(|pt| can_probe(stream.mid(), pt));
    }
    queue
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::format::CodecConfig;
    use crate::media::{MID_PROBE, Media, MediaKind};
    use crate::rtp_::{ExtensionMap, MidRid, Pt, ReceptionReport, RtcpFb};

    use super::super::{RtpWrite, Streams};
    use super::*;

    fn enqueue_one(streams: &mut Streams, ssrc: Ssrc, now: Instant) {
        let stream = streams.stream_tx(&ssrc).unwrap();
        stream.write_rtp(RtpWrite::new(
            Pt::new_with_value(96),
            1.into(),
            0,
            now,
            vec![1u8; 200],
        ));
    }

    fn init_and_timestamp(
        streams: &mut Streams,
        medias: &[Media],
        codecs: &CodecConfig,
        now: Instant,
    ) {
        let mut fb = std::collections::VecDeque::new();
        let cfg = super::super::StreamTimeoutConfig {
            codecs,
            intervals: crate::config_mod::RtcpReportIntervals {
                audio: Duration::from_secs(5),
                video: Duration::from_secs(1),
            },
        };
        streams.handle_timeout(
            now,
            1.into(),
            false,
            |mid| medias.iter().find(|m| m.mid() == mid).unwrap(),
            cfg,
            &mut fb,
        );
    }

    #[test]
    fn dirty_bookkeeping_dedups_and_relists_after_both_snapshot_paths() {
        let now = Instant::now();
        let codecs = CodecConfig::new_with_defaults();
        let exts = ExtensionMap::standard();
        let mut media_a = Media::from_direct_api("a".into(), 0, MediaKind::Video, exts.clone());
        let mut media_b = Media::from_direct_api("b".into(), 1, MediaKind::Video, exts);
        media_a.set_remote_pts(vec![Pt::new_with_value(96)]);
        media_b.set_remote_pts(vec![Pt::new_with_value(96)]);
        let medias = [media_a, media_b];

        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        streams.declare_stream_tx(10.into(), Some(11.into()), MidRid("a".into(), None));
        streams.declare_stream_tx(20.into(), Some(21.into()), MidRid("b".into(), None));

        // Repeated mutable access and buffer resets list each stream only once.
        streams.stream_tx(&10.into()).unwrap();
        streams.stream_tx(&10.into()).unwrap();
        streams.reset_buffers_tx("a".into());
        assert_eq!(streams.tx_queues.dirty_ssrcs(), &[10.into(), 20.into()]);

        init_and_timestamp(&mut streams, &medias, &codecs, now);

        // Incremental snapshot drains dirty list and allows re-dirtying.
        let queues: Vec<_> = streams.send_queue_states(now, |_, _| true).collect();
        assert!(streams.tx_queues.dirty_ssrcs().is_empty());
        assert_eq!(
            queues.len(),
            1,
            "only single best padding queue yielded when idle"
        );

        // Re-dirtying stream 10 works after incremental drain.
        enqueue_one(&mut streams, 10.into(), now);
        assert_eq!(streams.tx_queues.dirty_ssrcs(), &[10.into()]);
        init_and_timestamp(&mut streams, &medias, &codecs, now);
        let queues: Vec<_> = streams.send_queue_states(now, |_, _| true).collect();
        assert!(
            queues
                .iter()
                .any(|q| q.midrid == MidRid("a".into(), None) && q.snapshot.packet_count == 1)
        );

        // Full rebuild path (entering probe) also clears dirty flags so streams can be re-dirtied.
        streams.set_probe_media(Some(("a".into(), Pt::new_with_value(96))));
        let _: Vec<_> = streams.send_queue_states(now, |_, _| true).collect();
        assert!(streams.tx_queues.dirty_ssrcs().is_empty());
        streams.stream_tx(&20.into()).unwrap();
        assert_eq!(streams.tx_queues.dirty_ssrcs(), &[20.into()]);

        // Removing an active stream drops it from cached active/padding state immediately.
        assert!(streams.remove_stream_tx(10.into()));
        assert!(streams.remove_stream_tx(20.into()));
        streams.set_probe_media(None);
        let queues: Vec<_> = streams.send_queue_states(now, |_, _| true).collect();
        assert!(queues.is_empty());
    }

    #[test]
    fn non_nack_rtcp_does_not_dirty_tx_stream() {
        let now = Instant::now();
        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        streams.declare_stream_tx(10.into(), Some(11.into()), MidRid("a".into(), None));
        let _: Vec<_> = streams.send_queue_states(now, |_, _| true).collect();
        assert!(streams.tx_queues.dirty_ssrcs().is_empty());

        streams.handle_rtcp_tx(
            now,
            RtcpFb::ReceptionReport(ReceptionReport {
                ssrc: 10.into(),
                fraction_lost: 0,
                packets_lost: 0,
                max_seq: 1,
                jitter: 0,
                last_sr_time: 0,
                last_sr_delay: 0,
            }),
        );
        streams.handle_rtcp_tx(now, RtcpFb::Pli(10.into()));
        streams.handle_rtcp_tx(now, RtcpFb::SrReq(10.into()));
        assert!(
            streams.tx_queues.dirty_ssrcs().is_empty(),
            "non-NACK RTCP must not dirty idle transmit streams"
        );

        streams.handle_rtcp_tx(now, RtcpFb::Nack(10.into(), crate::rtp_::ReportList::new()));
        assert_eq!(streams.tx_queues.dirty_ssrcs(), &[10.into()]);
    }

    #[test]
    fn retained_state_padding_winner_fallback_and_probe_invalidation() {
        let now = Instant::now();
        let codecs = CodecConfig::new_with_defaults();
        let exts = ExtensionMap::standard();
        let medias = [
            Media::from_direct_api("a".into(), 0, MediaKind::Video, exts.clone()),
            Media::from_direct_api("b".into(), 1, MediaKind::Video, exts),
        ];

        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        streams.declare_stream_tx(10.into(), Some(11.into()), MidRid("a".into(), None));
        streams.declare_stream_tx(20.into(), Some(21.into()), MidRid("b".into(), None));
        init_and_timestamp(&mut streams, &medias, &codecs, now);

        // Emit on B at t+10ms so B becomes the best padding winner over A (never emitted).
        let t1 = now + Duration::from_millis(10);
        enqueue_one(&mut streams, 20.into(), t1);
        init_and_timestamp(&mut streams, &medias, &codecs, t1);
        let mut buf = Vec::new();
        assert!(
            streams
                .stream_tx(&20.into())
                .unwrap()
                .poll_packet(
                    t1,
                    &ExtensionMap::standard(),
                    None,
                    codecs.params(),
                    &mut buf
                )
                .is_some()
        );
        let queues: Vec<_> = streams.send_queue_states(t1, |_, _| true).collect();
        assert_eq!(queues.len(), 1);
        assert_eq!(queues[0].midrid, MidRid("b".into(), None));

        // Unchanged queues remain retained when nothing is dirty.
        let queues2: Vec<_> = streams.send_queue_states(t1, |_, _| true).collect();
        assert_eq!(queues2.len(), 1);
        assert_eq!(queues2[0].midrid, MidRid("b".into(), None));

        // Emit on A at t+20ms so A replaces B as the padding winner.
        let t2 = now + Duration::from_millis(20);
        enqueue_one(&mut streams, 10.into(), t2);
        init_and_timestamp(&mut streams, &medias, &codecs, t2);
        assert!(
            streams
                .stream_tx(&10.into())
                .unwrap()
                .poll_packet(
                    t2,
                    &ExtensionMap::standard(),
                    None,
                    codecs.params(),
                    &mut buf
                )
                .is_some()
        );
        let queues3: Vec<_> = streams.send_queue_states(t2, |_, _| true).collect();
        assert_eq!(queues3.len(), 1);
        assert_eq!(queues3[0].midrid, MidRid("a".into(), None));

        // Removing the winner A falls back to B cleanly.
        assert!(streams.remove_stream_tx(10.into()));
        let queues4: Vec<_> = streams.send_queue_states(t2, |_, _| true).collect();
        assert_eq!(queues4.len(), 1);
        assert_eq!(queues4[0].midrid, MidRid("b".into(), None));

        // During an active probe, invalidating media eligibility switches B out and enables probe fallback.
        streams.set_probe_media(Some(("a".into(), Pt::new_with_value(96))));
        let queues5: Vec<_> = streams
            .send_queue_states(t2, |mid, _| mid == Mid::from("b"))
            .collect();
        assert_eq!(queues5.len(), 1);
        assert_eq!(queues5[0].midrid, MidRid("b".into(), None));

        // Remote SDP makes B inactive while probe binding ("a", 96) stays unchanged.
        streams.invalidate_probe_eligibility();
        let queues6: Vec<_> = streams.send_queue_states(t2, |_, _| false).collect();
        assert_eq!(queues6.len(), 1);
        assert_eq!(queues6[0].midrid, MidRid(MID_PROBE, None));
        assert!(queues6[0].use_for_padding);

        // Consecutive probe clusters with the same binding clear queued fallback padding.
        streams
            .stream_tx_by_midrid(MidRid(MID_PROBE, None))
            .unwrap()
            .generate_padding(800);
        let queues7: Vec<_> = streams.send_queue_states(t2, |_, _| false).collect();
        assert!(queues7[0].snapshot.packet_count > 0);
        streams.set_probe_media(None);
        streams.set_probe_media(Some(("a".into(), Pt::new_with_value(96))));
        let queues8: Vec<_> = streams.send_queue_states(t2, |_, _| false).collect();
        assert_eq!(queues8.len(), 1);
        assert_eq!(queues8[0].snapshot.packet_count, 0);
    }
}
