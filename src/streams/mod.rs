use std::collections::{HashMap, VecDeque};
use std::fmt::{self};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use crate::config_mod::RtcpReportIntervals;
use crate::format::CodecConfig;
use crate::format::PayloadParams;
use crate::media::{KeyframeRequest, MID_PROBE, Media, SenderFeedback};
use crate::pacer::QueueState;
use crate::packet::Vp8Patch;
use crate::rtp_::MidRid;
use crate::rtp_::Ssrc;
use crate::rtp_::{Bitrate, Frequency, Pt};
use crate::rtp_::{DlrrItem, Rtcp, RtcpFb, RtpHeader};
use crate::rtp_::{MediaTime, SenderInfo};
use crate::rtp_::{Mid, Rid, SeqNo};
use crate::util::already_happened;

use self::receive::RegisterUpdateReceipt;
pub use self::receive::StreamRx;
pub use self::send::{RtpWrite, StreamTx, StreamTxQueueInfo};

mod receive;
pub(crate) mod register;
pub(crate) mod register_nack;
mod rtx_cache;
pub(crate) mod rtx_cache_buf;
mod send;
mod send_queue;
mod send_stats;

pub(crate) use send::{DEFAULT_RTX_CACHE_DURATION, DEFAULT_RTX_RATIO_CAP};

pub(crate) struct StreamTimeoutConfig<'a> {
    pub(crate) codecs: &'a CodecConfig,
    pub(crate) intervals: RtcpReportIntervals,
}

/// Packet of RTP data.
///
/// As emitted by [`Event::RtpPacket`][crate::Event::RtpPacket] when using rtp mode.
#[derive(PartialEq, Eq)]
pub struct RtpPacket {
    /// Extended sequence number to avoid having to deal with ROC.
    pub seq_no: SeqNo,

    /// Extended RTP time in the clock frequency of the codec. To avoid dealing with ROC.
    ///
    /// For a newly scheduled outgoing packet, the clock_rate is not correctly set until
    /// we do the poll_output().
    pub time: MediaTime,

    /// Parsed RTP header.
    pub header: RtpHeader,

    /// RTP payload. This contains no header.
    pub payload: Arc<[u8]>,

    vp8_patch: Option<Vp8Patch>,

    /// str0m server timestamp.
    ///
    /// This timestamp has nothing to do with RTP itself. For outgoing packets, this is when
    /// the packet was first handed over to str0m and enqueued in the outgoing send buffers.
    /// For incoming packets it's the time we received the network packet.
    pub timestamp: Instant,

    /// Sender information from the most recent Sender Report(SR).
    ///
    /// If no Sender Report(SR) has been received or this packet is being sent by str0m this is [`None`].
    pub last_sender_info: Option<SenderInfo>,

    /// Whether this packet can be nacked.
    ///
    /// This is often false for audio, but might also be false for discardable frames when
    /// using temporal encoding as in a VP8 simulcast situation.
    pub(crate) nackable: bool,
}

/// Event when an encoded stream is considered paused/unpaused.
///
/// This means the stream has not received any data for some time (default 1.5 seconds).
#[derive(Debug)]
pub struct StreamPaused {
    /// The main SSRC of the encoded stream that paused.
    pub ssrc: Ssrc,

    /// The mid the encoded stream belongs to.
    pub mid: Mid,

    /// The rid, if the encoded stream has a rid.
    pub rid: Option<Rid>,

    /// Whether the stream is paused or not.
    pub paused: bool,
}

/// 255 is out of range for a real PT, which is 7 bit.
const BLANK_PACKET_DEFAULT_PT: Pt = Pt::new_with_value(255);

impl RtpPacket {
    fn blank() -> RtpPacket {
        RtpPacket {
            seq_no: 0.into(),
            time: MediaTime::from_90khz(0),
            header: RtpHeader {
                payload_type: BLANK_PACKET_DEFAULT_PT,
                ..Default::default()
            },
            payload: Arc::default(), // This payload is never used. See RtpHeader::create_padding_packet
            vp8_patch: None,
            nackable: false,
            last_sender_info: None,
            timestamp: already_happened(),
        }
    }
}

/// Holder of incoming/outgoing encoded streams.
///
/// Each encoded stream is uniquely identified by an SSRC. The concept of mid/rid sits on the Media
/// level together with the ability to translate a mid/rid to an encoded stream.
#[derive(Debug)]
pub(crate) struct Streams {
    /// All incoming encoded streams.
    streams_rx: HashMap<Ssrc, StreamRx>,

    /// Each incoming SSRC is mapped to a Mid/Ssrc. The Ssrc in the value is for the case
    /// where the incoming SSRC is for an RTX and we want the "main".
    rx_lookup: HashMap<Ssrc, RxLookup>,

    /// Time we last cleaned up unused entries from source_keys_rx.
    last_rx_lookup_cleanup: Instant,

    /// All outgoing encoded streams.
    streams_tx: HashMap<Ssrc, StreamTx>,

    /// Outgoing streams mutably accessed since the last pacer update.
    dirty_tx: Vec<Ssrc>,

    /// Cached earliest SR deadline across `streams_tx`.
    next_sr_at: Cached<Option<Instant>>,

    /// Cached earliest RR deadline across non-probe `streams_rx`.
    next_rr_at: Cached<Option<Instant>>,

    /// Flat indexed min-heap of active pause-check deadlines kept in sync with
    /// `StreamRx::check_paused_at` so `paused_at()` is O(1) without tree allocations.
    pause_heap: PauseHeap,

    /// Cached result of `streams_rx.values().any(|s| s.nack_enabled())`.
    any_nack_enabled: Cached<bool>,

    /// Conservative flag: `true` if any `StreamRx` might have a pending keyframe/REMB request.
    has_rx_requests: bool,

    /// Non-media padding source. Its sequence counter survives media changes.
    probe_tx: StreamTx,
    probe_media: Option<(Mid, Pt)>,

    /// Local SSRC used before we got any StreamTx. This is used for RTCP if we don't
    /// have any reasonable value to use.
    default_ssrc_tx: Ssrc,

    /// We need to report all RR/SR for a Mid together in one RTCP. This is a dynamic
    /// list that we don't want to allocate on every handle_timeout.
    mids_to_report: Vec<Mid>,

    /// Whether periodic statistics reports are expected to be generated. This informs us on
    /// whether we should be holding onto data needed for those reports or not.
    enable_stats: bool,

    /// Threshold above which an outgoing RTP packet triggers an MTU warning. Used as a
    /// hard cap when selecting RTX cache entries for spurious padding.
    mtu_warn: usize,
    pause_threshold: Duration,
}

/// Delay between cleaning up the RxLookup.
const RX_LOOKUP_CLEANUP_INTERVAL: Duration = Duration::from_millis(10_000);

/// How old an RxLookup entry may be.
const RX_LOOKUP_EXPIRY: Duration = Duration::from_millis(30_000);

#[derive(Debug)]
struct RxLookup {
    mid: Mid,
    main: Ssrc,
    last_used: Instant,
}

impl Streams {
    pub(crate) fn new(enable_stats: bool, mtu_warn: usize, pause_threshold: Duration) -> Self {
        Self {
            streams_rx: Default::default(),
            rx_lookup: Default::default(),
            last_rx_lookup_cleanup: already_happened(),
            streams_tx: Default::default(),
            dirty_tx: Vec::new(),
            next_sr_at: Cached::Dirty,
            next_rr_at: Cached::Dirty,
            pause_heap: PauseHeap::default(),
            any_nack_enabled: Cached::Dirty,
            has_rx_requests: false,
            probe_tx: StreamTx::new_probe(mtu_warn),
            probe_media: None,
            default_ssrc_tx: 0.into(), // this will be changed
            mids_to_report: Vec::with_capacity(10),
            enable_stats,
            mtu_warn,
            pause_threshold,
        }
    }

    pub(crate) fn map_dynamic_by_rid(
        &mut self,
        ssrc: Ssrc,
        midrid: MidRid,
        media: &mut Media,
        payload: PayloadParams,
        is_main: bool,
    ) {
        // This is the point of the function.
        let rid = midrid
            .rid()
            .expect("map_dynamic_by_rid to be called with Rid");

        // Check if the mid/rid combo is not expected
        if !media.rids_rx().contains(rid) {
            trace!("Mid does not expect rid: {} {}", midrid.mid(), rid);
            return;
        }

        let maybe_stream = self.stream_rx_by_midrid_ref(midrid);

        let (ssrc_main, rtx) = if is_main {
            let maybe_rtx = maybe_stream.and_then(|s| s.rtx());
            (ssrc, maybe_rtx)
        } else {
            // This can bail if the main SSRC has not been discovered yet.
            let Some(stream) = maybe_stream else {
                return;
            };
            (stream.ssrc(), Some(ssrc))
        };

        self.map_dynamic_finish(midrid, ssrc_main, rtx, media, payload);
    }

    pub(crate) fn map_dynamic_by_pt(
        &mut self,
        ssrc: Ssrc,
        midrid: MidRid,
        media: &mut Media,
        payload: PayloadParams,
        is_main: bool,
    ) {
        if media.rids_rx().is_specific() {
            trace!(
                "Media expects rid and RTP packet has only mid: {:?}",
                media.rids_rx()
            );
            return;
        }

        let maybe_stream = self.stream_rx_by_midrid_ref(midrid);

        let (ssrc_main, rtx) = if is_main {
            let maybe_rtx = maybe_stream.and_then(|s| s.rtx());
            (ssrc, maybe_rtx)
        } else {
            // This can bail if the main SSRC has not been discovered yet.
            let Some(stream) = maybe_stream else {
                return;
            };
            // The main is the SSRC in the stream already. The incoming is RTX.
            let ssrc_main = stream.ssrc();
            (ssrc_main, Some(ssrc))
        };

        self.map_dynamic_finish(midrid, ssrc_main, rtx, media, payload);
    }

    #[allow(clippy::too_many_arguments)]
    fn map_dynamic_finish(
        &mut self,
        midrid: MidRid,
        ssrc_main: Ssrc,
        rtx: Option<Ssrc>,
        media: &mut Media,
        payload: PayloadParams,
    ) {
        let maybe_stream = self.stream_rx_by_midrid_ref(midrid);

        if let Some(stream) = maybe_stream {
            let ssrc_from = stream.ssrc();
            let rtx_from = stream.rtx();

            // Handle changes in SSRC.
            if ssrc_from != ssrc_main {
                // We got a change in main SSRC for this stream.
                let did_change = self.change_stream_rx_ssrc(ssrc_from, ssrc_main);

                // When the SSRC changes, any payload type on this RID can start with
                // a new sequence number. Reset all depayloaders for the RID.
                if did_change {
                    media.reset_depayloaders_for_rid(midrid.rid());
                }
            }

            // Handle changes in RTX
            if let (Some(rtx_from), Some(rtx_to)) = (rtx_from, rtx) {
                if rtx_from != rtx_to {
                    self.change_stream_rx_rtx(rtx_from, rtx_to);
                }
            }
        }

        // If we don't have an RTX PT configured, we don't want NACK.
        let suppress_nack = payload.resend.is_none();

        // If stream already exists, this might only "fill in" the RTX.
        self.expect_stream_rx(ssrc_main, rtx, midrid, suppress_nack);
    }

    pub fn expect_stream_rx(
        &mut self,
        ssrc: Ssrc,
        rtx: Option<Ssrc>,
        midrid: MidRid,
        suppress_nack: bool,
    ) -> &mut StreamRx {
        self.invalidate_rx_caches();
        self.has_rx_requests = true;
        let stream = self.streams_rx.entry(ssrc).or_insert_with(|| {
            let mut stream = StreamRx::new(ssrc, midrid, suppress_nack, self.pause_threshold);
            stream.set_pause_slot(self.pause_heap.alloc_slot());
            stream
        });

        if let Some(rtx) = rtx {
            stream.maybe_reset_rtx(rtx);
        }

        stream
    }

    pub fn remove_stream_rx(&mut self, ssrc: Ssrc) -> bool {
        let removed = self.streams_rx.remove(&ssrc);
        let existed = removed.is_some();
        if let Some(stream) = removed {
            self.pause_heap.free_slot(stream.pause_slot());
            self.invalidate_rx_caches();
        }
        self.rx_lookup.retain(|k, l| *k != ssrc && l.main != ssrc);

        existed
    }

    pub fn declare_stream_tx(
        &mut self,
        ssrc: Ssrc,
        rtx: Option<Ssrc>,
        midrid: MidRid,
    ) -> &mut StreamTx {
        self.next_sr_at.invalidate();
        let stream = self
            .streams_tx
            .entry(ssrc)
            .or_insert_with(|| StreamTx::new(ssrc, rtx, midrid, self.enable_stats, self.mtu_warn));
        mark_tx_dirty(&mut self.dirty_tx, ssrc, stream);
        stream
    }

    pub fn remove_stream_tx(&mut self, ssrc: Ssrc) -> bool {
        let existed = self.streams_tx.remove(&ssrc).is_some();
        if existed {
            self.dirty_tx.push(ssrc);
            self.next_sr_at.invalidate();
        }
        existed
    }

    pub(crate) fn invalidate_sr_cache(&mut self) {
        self.next_sr_at.invalidate();
    }

    pub(crate) fn invalidate_rx_caches(&mut self) {
        self.next_rr_at.invalidate();
        self.any_nack_enabled.invalidate();
    }

    pub(crate) fn local_sender_ssrcs(&self) -> Vec<Ssrc> {
        self.streams_tx
            .values()
            .flat_map(|s| std::iter::once(s.ssrc()).chain(s.rtx()))
            .collect()
    }

    pub(crate) fn reset_send_buffers(&mut self) {
        for (&ssrc, stream) in &mut self.streams_tx {
            stream.reset_buffers();
            mark_tx_dirty(&mut self.dirty_tx, ssrc, stream);
        }
    }

    pub fn stream_rx(&mut self, ssrc: &Ssrc) -> Option<&mut StreamRx> {
        let stream = self.streams_rx.get_mut(ssrc)?;
        self.next_rr_at.invalidate();
        self.any_nack_enabled.invalidate();
        self.has_rx_requests = true;
        Some(stream)
    }

    /// Borrow a receive stream for incoming RTP packet processing with targeted
    /// cache updates so steady-state packets do not rescan all receive streams.
    pub(crate) fn stream_rx_for_rtp(&mut self, ssrc: &Ssrc) -> Option<StreamRxPacket<'_>> {
        let stream = self.streams_rx.get_mut(ssrc)?;
        Some(StreamRxPacket {
            stream,
            pause_heap: &mut self.pause_heap,
            any_nack_enabled: &mut self.any_nack_enabled,
        })
    }

    /// Borrow a receive stream for incoming RTCP feedback (`SR`, `SDES`, `DLRR`, `BYE`),
    /// which does not affect receive timers, NACK eligibility, or pending requests.
    pub(crate) fn stream_rx_for_rtcp(&mut self, ssrc: &Ssrc) -> Option<&mut StreamRx> {
        self.streams_rx.get_mut(ssrc)
    }

    pub fn stream_tx(&mut self, ssrc: &Ssrc) -> Option<&mut StreamTx> {
        let stream = self.streams_tx.get_mut(ssrc)?;
        mark_tx_dirty(&mut self.dirty_tx, *ssrc, stream);
        Some(stream)
    }

    #[cfg(test)]
    pub(crate) fn stream_tx_ref(&self, ssrc: &Ssrc) -> Option<&StreamTx> {
        self.streams_tx.get(ssrc)
    }

    #[cfg(test)]
    pub(crate) fn rx_cache_state(&self) -> (bool, bool, bool) {
        (
            matches!(self.next_rr_at, Cached::Clean(_)),
            matches!(self.any_nack_enabled, Cached::Clean(_)),
            self.has_rx_requests,
        )
    }

    /// Lookup the "main" SSRC and mid for a given SSRC(main or RTX).
    pub(crate) fn mid_ssrc_rx_by_ssrc_or_rtx(
        &mut self,
        now: Instant,
        ssrc: Ssrc,
    ) -> Option<(Mid, Ssrc)> {
        // A direct hit on SSRC is to prefer. The idea is that mid/rid are only sent
        // for the initial x seconds and then we start using SSRC only instead.
        if let Some(r) = self.rx_lookup.get_mut(&ssrc) {
            r.last_used = now;
            return Some((r.mid, r.main));
        }

        let maybe_stream = self.stream_rx_by_ssrc_or_rtx(ssrc);
        if let Some(stream) = maybe_stream {
            let mid = stream.mid();
            let ssrc_main = stream.ssrc();

            self.rx_lookup.insert(
                ssrc,
                RxLookup {
                    mid,
                    main: ssrc_main,
                    last_used: now,
                },
            );

            return Some((mid, ssrc_main));
        }

        None
    }

    pub(crate) fn regular_feedback_at(&mut self, i: RtcpReportIntervals) -> Option<Instant> {
        let r = self.next_rr_at(i);
        let s = self.next_sr_at(i);
        match (r, s) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn next_rr_at(&mut self, i: RtcpReportIntervals) -> Option<Instant> {
        self.next_rr_at.get_or_compute(|| {
            self.streams_rx
                .values()
                .filter(|s| !s.ssrc().is_probe())
                .map(|s| s.receiver_report_at(i))
                .min()
        })
    }

    fn next_sr_at(&mut self, i: RtcpReportIntervals) -> Option<Instant> {
        self.next_sr_at.get_or_compute(|| {
            self.streams_tx
                .values()
                .map(|s| s.sender_report_at(i))
                .min()
        })
    }

    pub(crate) fn paused_at(&self) -> Option<Instant> {
        self.pause_heap.peek()
    }

    pub(crate) fn send_stream(&self) -> Option<Instant> {
        let any_need_timeout = self
            .dirty_tx
            .iter()
            .any(|ssrc| self.streams_tx.get(ssrc).is_some_and(|s| s.need_timeout()));
        if any_need_timeout {
            Some(already_happened())
        } else {
            None
        }
    }

    pub(crate) fn pending_request(&mut self) -> Option<Instant> {
        if !self.has_rx_requests {
            return None;
        }
        if self.streams_rx.values().any(|s| s.has_pending_request()) {
            Some(already_happened())
        } else {
            self.has_rx_requests = false;
            None
        }
    }

    /// Returns whether any receive stream transitioned into paused state.
    pub(crate) fn handle_timeout(
        &mut self,
        now: Instant,
        sender_ssrc: Ssrc,
        do_nack: bool,
        medias: &[Media],
        config: StreamTimeoutConfig<'_>,
        feedback: &mut VecDeque<Rtcp>,
    ) -> bool {
        let any_paused =
            self.handle_timeout_rx(now, sender_ssrc, do_nack, config.intervals, feedback);
        self.handle_timeout_tx(now, medias, config, feedback);

        if now > self.rx_lookup_at() {
            self.rx_lookup
                .retain(|_, l| now - l.last_used <= RX_LOOKUP_EXPIRY);
            self.last_rx_lookup_cleanup = now;
        }

        any_paused
    }

    fn handle_timeout_rx(
        &mut self,
        now: Instant,
        sender_ssrc: Ssrc,
        do_nack: bool,
        intervals: RtcpReportIntervals,
        feedback: &mut VecDeque<Rtcp>,
    ) -> bool {
        let rr_due = self.next_rr_at(intervals).is_some_and(|t| now >= t);
        let rx_active = rr_due || do_nack || self.has_rx_requests;

        if rx_active {
            self.mids_to_report.clear();
            if rr_due {
                for stream in self.streams_rx.values() {
                    if stream.need_rr(now, intervals) {
                        self.mids_to_report.push(stream.mid());
                    }
                }
            }

            for stream in self.streams_rx.values_mut() {
                if self.has_rx_requests {
                    stream.maybe_create_keyframe_request(sender_ssrc, feedback);
                    stream.maybe_create_remb_request(sender_ssrc, feedback);
                }

                // All StreamRx belonging to the same Mid are reported together.
                if rr_due && self.mids_to_report.contains(&stream.mid()) {
                    stream.create_rr_and_update(now, sender_ssrc, feedback);
                }

                if do_nack {
                    stream.maybe_create_nack(now, sender_ssrc, feedback);
                }
            }

            self.has_rx_requests = false;
            if rr_due {
                self.next_rr_at.invalidate();
            }
            if do_nack {
                self.any_nack_enabled.invalidate();
            }
        }

        let mut any_paused = false;
        while let Some(ssrc) = self.pause_heap.pop_due(now) {
            let Some(stream) = self.streams_rx.get_mut(&ssrc) else {
                continue;
            };
            any_paused |= stream.handle_timeout(now);
            if let Some(remaining) = stream.paused_at() {
                self.pause_heap.upsert(stream.pause_slot(), remaining, ssrc);
            }
        }
        if any_paused {
            self.any_nack_enabled.invalidate();
        }

        any_paused
    }

    fn handle_timeout_tx(
        &mut self,
        now: Instant,
        medias: &[Media],
        config: StreamTimeoutConfig<'_>,
        feedback: &mut VecDeque<Rtcp>,
    ) {
        let StreamTimeoutConfig { codecs, intervals } = config;
        let sr_due = self.next_sr_at(intervals).is_some_and(|t| now >= t);

        if sr_due {
            self.mids_to_report.clear();
            for stream in self.streams_tx.values() {
                if stream.need_sr(now, intervals) {
                    self.mids_to_report.push(stream.mid());
                }
            }

            if !self.mids_to_report.is_empty() {
                for stream in self.streams_tx.values_mut() {
                    // All StreamTx belonging to the same Mid are reported together.
                    if self.mids_to_report.contains(&stream.mid()) {
                        stream.create_sr_and_update(now, feedback);
                    }
                }
            }
            self.next_sr_at.invalidate();
        }

        let mut initialized_any = false;
        for &ssrc in &self.dirty_tx {
            let Some(stream) = self.streams_tx.get_mut(&ssrc) else {
                continue;
            };
            let mid = stream.mid();
            // Finding the first (main) PT that also has RTX for the Media is expensive,
            // this closure is run only when needed.
            // The unwrap is okay because we cannot have StreamTx with a Mid without the corresponding Media.
            let get_media = move || (medias.iter().find(|m| m.mid() == mid).unwrap(), codecs);
            initialized_any |= stream.handle_timeout(now, get_media);
        }
        if initialized_any {
            self.next_sr_at.invalidate();
        }
    }

    pub(crate) fn poll_keyframe_request(&mut self) -> Option<KeyframeRequest> {
        self.streams_tx.values_mut().find_map(|s| {
            let kind = s.poll_keyframe_request()?;
            Some(KeyframeRequest {
                mid: s.mid(),
                rid: s.rid(),
                kind,
            })
        })
    }

    pub(crate) fn poll_sender_feedback(&mut self) -> Option<SenderFeedback> {
        self.streams_rx.values_mut().find_map(|s| {
            let (sender_info, at) = s.poll_sender_info()?;

            Some(SenderFeedback {
                mid: s.mid(),
                rid: s.rid(),
                received_at: at,
                sender_info,
            })
        })
    }

    pub(crate) fn poll_remb_request(&mut self) -> Option<(Mid, Bitrate)> {
        self.streams_tx
            .values_mut()
            .find_map(|s| s.poll_remb_request().map(|b| (s.mid(), b)))
    }

    pub(crate) fn poll_stream_paused(&mut self) -> Option<StreamPaused> {
        self.streams_rx.values_mut().find_map(|s| s.poll_paused())
    }

    pub(crate) fn has_stream_rx(&self, ssrc: Ssrc) -> bool {
        self.streams_rx.contains_key(&ssrc)
    }

    pub(crate) fn has_stream_tx(&self, ssrc: Ssrc) -> bool {
        self.streams_tx.contains_key(&ssrc)
    }

    pub(crate) fn handle_dlrr(&mut self, now: Instant, dlrr: DlrrItem) {
        let is_default_ssrc = !self.default_ssrc_tx.is_probe() && dlrr.ssrc == self.default_ssrc_tx;
        if !is_default_ssrc && !self.has_stream_tx(dlrr.ssrc) {
            trace!("Ignoring DLRR for unknown local SSRC: {}", dlrr.ssrc);
            return;
        }

        // DLRR identifies our RRTR sender, not a remote media SSRC. The measured
        // round trip is shared by receive streams on this peer's transport.
        for stream in self.streams_rx.values_mut() {
            stream.handle_rtcp(now, RtcpFb::DlrrItem(dlrr));
        }
    }

    pub(crate) fn streams_rx(&mut self) -> impl Iterator<Item = &mut StreamRx> {
        self.streams_rx.values_mut()
    }

    pub(crate) fn streams_tx(&mut self) -> impl Iterator<Item = &mut StreamTx> {
        self.streams_tx.values_mut()
    }

    pub(crate) fn ssrcs_tx(&self, mid: Mid) -> Vec<(Ssrc, Option<Ssrc>)> {
        self.streams_tx
            .values()
            .filter(|s| s.mid() == mid)
            .map(|s| (s.ssrc(), s.rtx()))
            .collect()
    }

    pub(crate) fn new_ssrc(&self) -> Ssrc {
        loop {
            // This new guarantees we never get SSRC 0 (reserved for BWE probes)
            let ssrc = Ssrc::new();

            let has_ssrc = self.has_stream_rx(ssrc) || self.has_stream_tx(ssrc);

            if has_ssrc {
                continue;
            }

            // Need to check RTX as well.
            let has_rtx_rx = self.streams_rx.values().any(|s| s.rtx() == Some(ssrc));
            if has_rtx_rx {
                continue;
            }

            let has_rtx_tx = self.streams_tx.values().any(|s| s.rtx() == Some(ssrc));
            if has_rtx_tx {
                continue;
            }

            // Not used
            break ssrc;
        }
    }

    pub fn new_ssrc_pair(&self) -> (Ssrc, Ssrc) {
        let ssrc = self.new_ssrc();

        let rtx = loop {
            let proposed = self.new_ssrc();
            // Avoid clashing with just allocated main SSRC.
            if proposed != ssrc {
                break proposed;
            }
        };

        (ssrc, rtx)
    }

    pub(crate) fn first_ssrc_remote(&self) -> Ssrc {
        *self.streams_rx.keys().next().unwrap_or(&0.into())
    }

    pub(crate) fn first_ssrc_local(&mut self) -> Ssrc {
        if let Some(ssrc) = self.streams_tx.keys().next() {
            // If there is some local Tx SSRC, use that.
            *ssrc
        } else {
            // Fallback in case we don't have any Tx SSRC.
            if *self.default_ssrc_tx == 0 {
                // Do not use 0, allocate one that is not in session already.
                self.default_ssrc_tx = self.new_ssrc();
            }
            self.default_ssrc_tx
        }
    }

    /// Bind the probe source only while a cluster is authorized. Changing the
    /// binding drops queued padding but preserves the SSRC's SRTP sequence.
    ///
    /// Returns `true` when the binding changed.
    pub(crate) fn set_probe_media(&mut self, media: Option<(Mid, Pt)>) -> bool {
        if media == self.probe_media {
            return false;
        }
        self.probe_tx.reset_buffers();
        if let Some((mid, pt)) = media {
            self.probe_tx.set_probe_media(mid, pt);
        }
        self.probe_media = media;
        true
    }

    #[cfg(test)]
    pub(crate) fn send_queue_states(
        &mut self,
        now: Instant,
        can_probe: impl FnMut(Mid, Pt) -> bool,
    ) -> impl Iterator<Item = QueueState> {
        self.send_queue_states_with_ssrc(now, can_probe)
            .map(|(_, q)| q)
    }

    pub(crate) fn send_queue_states_with_ssrc(
        &mut self,
        now: Instant,
        mut can_probe: impl FnMut(Mid, Pt) -> bool,
    ) -> impl Iterator<Item = (Option<Ssrc>, QueueState)> {
        self.dirty_tx.clear();
        // Snapshot each stream once, preferring media/RTX padding over the
        // fallback. No extra stream or retransmission-queue scan is needed.
        let mut media_padding = false;
        let mut probe_queue = self.probe_media.map(|_| {
            let mut queue = self.probe_tx.queue_state(now);
            queue.midrid = MidRid(MID_PROBE, None);
            queue
        });
        let mut streams = self.streams_tx.iter_mut();
        std::iter::from_fn(move || {
            if let Some((&ssrc, stream)) = streams.next() {
                stream.clear_dirty();
                let mut queue = stream.queue_state(now);
                if probe_queue.is_some() && queue.use_for_padding {
                    // Only negotiated feedback sources can provide probe padding.
                    // Ordinary padding keeps its existing eligibility.
                    queue.use_for_padding = stream
                        .padding_pt()
                        .is_some_and(|pt| can_probe(stream.mid(), pt));
                }
                media_padding |= queue.use_for_padding;
                return Some((Some(ssrc), queue));
            }
            let mut queue = probe_queue.take()?;
            queue.use_for_padding = !media_padding;
            Some((None, queue))
        })
    }

    pub(crate) fn update_dirty_tx_queue_states(
        &mut self,
        now: Instant,
        probe_active: bool,
        mut can_probe: impl FnMut(Mid, Pt) -> bool,
        mut on_state: impl FnMut(Ssrc, Option<QueueState>),
    ) {
        for ssrc in self.dirty_tx.drain(..) {
            let Some(stream) = self.streams_tx.get_mut(&ssrc) else {
                on_state(ssrc, None);
                continue;
            };
            stream.clear_dirty();
            let mut queue = stream.queue_state(now);
            if probe_active && queue.use_for_padding {
                queue.use_for_padding = stream
                    .padding_pt()
                    .is_some_and(|pt| can_probe(stream.mid(), pt));
            }
            on_state(ssrc, Some(queue));
        }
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
        if let Some(ssrc) = extra_ssrc {
            snapshot_tx(&mut self.streams_tx, ssrc, now, &mut on_state);
        }
        for ssrc in self.dirty_tx.drain(..) {
            if extra_ssrc == Some(ssrc) {
                continue;
            }
            snapshot_tx(&mut self.streams_tx, ssrc, now, &mut on_state);
        }
    }

    pub(crate) fn stream_tx_by_midrid(&mut self, midrid: MidRid) -> Option<&mut StreamTx> {
        if midrid == MidRid(MID_PROBE, None) {
            self.probe_media?;
            return Some(&mut self.probe_tx);
        }
        let (&ssrc, stream) = self
            .streams_tx
            .iter_mut()
            .find(|(_, s)| s.is_midrid(midrid))?;
        mark_tx_dirty(&mut self.dirty_tx, ssrc, stream);
        Some(stream)
    }

    pub(crate) fn stream_rx_by_midrid(&mut self, midrid: MidRid) -> Option<&mut StreamRx> {
        let stream = self.streams_rx.values_mut().find(|s| s.is_midrid(midrid))?;
        self.next_rr_at.invalidate();
        self.any_nack_enabled.invalidate();
        self.has_rx_requests = true;
        Some(stream)
    }

    /// Read-only receive stream lookup that preserves cached deadlines and request flags.
    pub(crate) fn stream_rx_by_midrid_ref(&self, midrid: MidRid) -> Option<&StreamRx> {
        self.streams_rx.values().find(|s| s.is_midrid(midrid))
    }

    pub(crate) fn remove_streams_by_mid(&mut self, mid: Mid) {
        let prev_tx = self.streams_tx.len();
        self.streams_tx.retain(|&ssrc, s| {
            let keep = s.mid() != mid;
            if !keep {
                self.dirty_tx.push(ssrc);
            }
            keep
        });
        if self.streams_tx.len() != prev_tx {
            self.next_sr_at.invalidate();
        }
        let prev_rx = self.streams_rx.len();
        self.streams_rx.retain(|_, s| {
            let keep = s.mid() != mid;
            if !keep {
                self.pause_heap.free_slot(s.pause_slot());
            }
            keep
        });
        if self.streams_rx.len() != prev_rx {
            self.invalidate_rx_caches();
        }
        self.rx_lookup.retain(|_, v| v.mid != mid);
    }

    /// An iterator over all the rx streams for a given mid.
    pub(crate) fn streams_rx_by_mid(&mut self, mid: Mid) -> impl Iterator<Item = &mut StreamRx> {
        self.streams_rx.values_mut().filter(move |s| s.mid() == mid)
    }

    pub(crate) fn reset_buffers_tx(&mut self, mid: Mid) {
        for (&ssrc, stream) in &mut self.streams_tx {
            if stream.mid() == mid {
                stream.reset_buffers();
                mark_tx_dirty(&mut self.dirty_tx, ssrc, stream);
            }
        }
    }

    pub(crate) fn reset_buffers_rx(
        &mut self,
        mid: Mid,
        max_seq_lookup: impl Fn(Ssrc) -> Option<SeqNo>,
    ) {
        self.invalidate_rx_caches();
        for s in self.streams_rx_by_mid(mid) {
            s.reset_buffers(&max_seq_lookup);
        }
    }

    pub(crate) fn change_stream_rx_ssrc(&mut self, ssrc_from: Ssrc, ssrc_to: Ssrc) -> bool {
        self.invalidate_rx_caches();
        // This unwrap is OK, because we can't call change_stream_rx_ssrc without first
        // knowing there is such a StreamRx.
        let maybe_change = self.streams_rx.get_mut(&ssrc_from).unwrap();

        // The StreamRx is allowed to not change the SSRC in case it is switching back
        // to the previous SSRC. This is to avoid flapping in case RTP packets arrive
        // out of order.
        let did_change = maybe_change.change_ssrc(ssrc_to);

        if did_change {
            // Unwrap is OK, see above.
            let to_change = self.streams_rx.remove(&ssrc_from).unwrap();
            let slot = to_change.pause_slot();
            self.pause_heap.update_ssrc(slot, ssrc_to);

            // Reinsert under new SSRC key.
            if let Some(replaced) = self.streams_rx.insert(ssrc_to, to_change) {
                self.pause_heap.free_slot(replaced.pause_slot());
            }

            // Remove previous mappings for the SSRC
            self.rx_lookup
                .retain(|k, l| *k != ssrc_from && l.main != ssrc_from);
        }

        did_change
    }

    fn change_stream_rx_rtx(&mut self, rtx_from: Ssrc, rtx_to: Ssrc) {
        // Remove the SSRC mapping
        self.rx_lookup.remove(&rtx_from);

        let Some(to_change) = self
            .streams_rx
            .values_mut()
            .find(|s| s.rtx() == Some(rtx_from))
        else {
            // If there's no main stream associated with the RTX our job is done.
            return;
        };

        to_change.maybe_reset_rtx(rtx_to);
        self.invalidate_rx_caches();
    }

    fn stream_rx_by_ssrc_or_rtx(&self, ssrc: Ssrc) -> Option<&StreamRx> {
        self.streams_rx
            .values()
            .find(|s| s.ssrc() == ssrc || s.rtx() == Some(ssrc))
    }

    /// Whether any receive stream currently needs NACK reports (see [`StreamRx::nack_enabled`]).
    pub(crate) fn any_nack_enabled(&mut self) -> bool {
        self.any_nack_enabled
            .get_or_compute(|| self.streams_rx.values().any(|s| s.nack_enabled()))
    }

    fn rx_lookup_at(&self) -> Instant {
        self.last_rx_lookup_cleanup + RX_LOOKUP_CLEANUP_INTERVAL
    }
}

/// Lazily recomputed cache slot for stream-wide deadlines and flags.
#[derive(Debug, Default, Clone, Copy)]
enum Cached<T> {
    #[default]
    Dirty,
    Clean(T),
}

impl<T: Copy> Cached<T> {
    fn get_or_compute(&mut self, compute: impl FnOnce() -> T) -> T {
        match *self {
            Cached::Clean(v) => v,
            Cached::Dirty => {
                let v = compute();
                *self = Cached::Clean(v);
                v
            }
        }
    }

    fn invalidate(&mut self) {
        *self = Cached::Dirty;
    }
}

const PAUSE_SLOT_ABSENT: usize = usize::MAX;

/// Flat indexed binary min-heap of `(deadline, slot, ssrc)` for `StreamRx`
/// pause checks. Backing `Vec`s retain capacity so steady-state RTP packet
/// updates perform zero heap allocations and zero hash lookups.
#[derive(Debug, Default)]
struct PauseHeap {
    heap: Vec<(Instant, usize, Ssrc)>,
    pos: Vec<usize>,
    free_slots: Vec<usize>,
}

impl PauseHeap {
    fn alloc_slot(&mut self) -> usize {
        if let Some(slot) = self.free_slots.pop() {
            debug_assert_eq!(self.pos[slot], PAUSE_SLOT_ABSENT);
            return slot;
        }
        let slot = self.pos.len();
        self.pos.push(PAUSE_SLOT_ABSENT);
        slot
    }

    fn free_slot(&mut self, slot: usize) {
        self.remove(slot);
        self.free_slots.push(slot);
    }

    fn peek(&self) -> Option<Instant> {
        self.heap.first().map(|&(at, _, _)| at)
    }

    fn upsert(&mut self, slot: usize, at: Instant, ssrc: Ssrc) {
        let idx = self.pos[slot];
        if idx != PAUSE_SLOT_ABSENT {
            let old = self.heap[idx].0;
            self.heap[idx] = (at, slot, ssrc);
            if at < old {
                self.sift_up(idx);
            } else if at > old {
                self.sift_down(idx);
            }
            return;
        }
        let idx = self.heap.len();
        self.heap.push((at, slot, ssrc));
        self.pos[slot] = idx;
        self.sift_up(idx);
    }

    fn pop_due(&mut self, now: Instant) -> Option<Ssrc> {
        let &(at, slot, ssrc) = self.heap.first()?;
        if now < at {
            return None;
        }
        self.remove_at(0);
        debug_assert_eq!(self.pos[slot], PAUSE_SLOT_ABSENT);
        Some(ssrc)
    }

    fn update_ssrc(&mut self, slot: usize, new_ssrc: Ssrc) {
        let idx = self.pos[slot];
        if idx != PAUSE_SLOT_ABSENT {
            self.heap[idx].2 = new_ssrc;
        }
    }

    fn remove(&mut self, slot: usize) {
        let idx = self.pos[slot];
        if idx != PAUSE_SLOT_ABSENT {
            self.remove_at(idx);
        }
    }

    fn remove_at(&mut self, idx: usize) {
        let (_, removed_slot, _) = self.heap.swap_remove(idx);
        self.pos[removed_slot] = PAUSE_SLOT_ABSENT;
        if idx < self.heap.len() {
            let (moved_at, moved_slot, _) = self.heap[idx];
            self.pos[moved_slot] = idx;
            if idx > 0 && moved_at < self.heap[(idx - 1) / 2].0 {
                self.sift_up(idx);
            } else {
                self.sift_down(idx);
            }
        }
    }

    fn sift_up(&mut self, mut idx: usize) {
        while idx > 0 {
            let parent = (idx - 1) / 2;
            if self.heap[idx].0 >= self.heap[parent].0 {
                break;
            }
            self.swap(idx, parent);
            idx = parent;
        }
    }

    fn sift_down(&mut self, mut idx: usize) {
        let len = self.heap.len();
        loop {
            let left = 2 * idx + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let smallest = if right < len && self.heap[right].0 < self.heap[left].0 {
                right
            } else {
                left
            };
            if self.heap[idx].0 <= self.heap[smallest].0 {
                break;
            }
            self.swap(idx, smallest);
            idx = smallest;
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        self.pos[self.heap[a].1] = a;
        self.pos[self.heap[b].1] = b;
    }
}

fn mark_tx_dirty(dirty_tx: &mut Vec<Ssrc>, ssrc: Ssrc, stream: &mut StreamTx) {
    if stream.mark_dirty() {
        dirty_tx.push(ssrc);
    }
}

/// Receive-stream handle for RTP packet processing that updates `Streams` caches
/// only when packet registration changes pause state.
pub(crate) struct StreamRxPacket<'a> {
    stream: &'a mut StreamRx,
    pause_heap: &'a mut PauseHeap,
    any_nack_enabled: &'a mut Cached<bool>,
}

impl StreamRxPacket<'_> {
    pub(crate) fn update_register(
        &mut self,
        now: Instant,
        header: &RtpHeader,
        clock_rate: Frequency,
        is_repair: bool,
        seq_no: SeqNo,
        is_resend: bool,
    ) -> RegisterUpdateReceipt {
        let prev = self.stream.paused_at();
        let receipt = self
            .stream
            .update_register(now, header, clock_rate, is_repair, seq_no, is_resend);
        let next = self.stream.paused_at();
        if prev != next {
            let slot = self.stream.pause_slot();
            match next {
                Some(at) => self.pause_heap.upsert(slot, at, self.stream.ssrc()),
                None => self.pause_heap.remove(slot),
            }
        }
        if receipt.unpaused {
            self.any_nack_enabled.invalidate();
        }
        receipt
    }
}

impl Deref for StreamRxPacket<'_> {
    type Target = StreamRx;

    fn deref(&self) -> &Self::Target {
        self.stream
    }
}

impl DerefMut for StreamRxPacket<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.stream
    }
}

fn snapshot_tx(
    streams_tx: &mut HashMap<Ssrc, StreamTx>,
    ssrc: Ssrc,
    now: Instant,
    on_state: &mut impl FnMut(Ssrc, MidRid, u32),
) {
    let Some(stream) = streams_tx.get_mut(&ssrc) else {
        on_state(ssrc, MidRid("".into(), None), 0);
        return;
    };
    stream.clear_dirty();
    let state = stream.queue_state(now);
    on_state(ssrc, state.midrid, state.snapshot.packet_count);
}

impl fmt::Debug for RtpPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RtpPacket")
            .field("seq_no", &self.seq_no)
            .field("time", &self.time)
            .field("header", &self.header)
            .field("payload", &self.payload.len())
            .field("nackable", &self.nackable)
            .field("timestamp", &self.timestamp)
            .finish()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn pause_heap_tracks_updates_removals_rekey_and_slot_reuse() {
        let base = Instant::now();
        let mut heap = PauseHeap::default();
        let s0 = heap.alloc_slot();
        let s1 = heap.alloc_slot();
        let s2 = heap.alloc_slot();

        heap.upsert(s0, base + Duration::from_millis(300), 10.into());
        heap.upsert(s1, base + Duration::from_millis(100), 20.into());
        heap.upsert(s2, base + Duration::from_millis(200), 30.into());
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(100)));

        // Advance earliest stream past the others; next earliest becomes root.
        heap.upsert(s1, base + Duration::from_millis(400), 20.into());
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(200)));

        // Pull s0 earlier than everything and rekey its SSRC.
        heap.upsert(s0, base + Duration::from_millis(50), 10.into());
        heap.update_ssrc(s0, 11.into());
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(50)));
        assert_eq!(heap.pop_due(base + Duration::from_millis(49)), None);
        assert_eq!(
            heap.pop_due(base + Duration::from_millis(50)),
            Some(11.into())
        );

        // Removing a slot frees it for reuse and preserves remaining order.
        heap.free_slot(s2);
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(400)));
        let reused = heap.alloc_slot();
        assert_eq!(reused, s2);
        heap.upsert(reused, base + Duration::from_millis(150), 40.into());
        assert_eq!(
            heap.pop_due(base + Duration::from_millis(200)),
            Some(40.into())
        );
        assert_eq!(
            heap.pop_due(base + Duration::from_millis(500)),
            Some(20.into())
        );
        assert_eq!(heap.peek(), None);
    }
}
