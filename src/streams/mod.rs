use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::{self};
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
use crate::rtp_::{Bitrate, Pt};
use crate::rtp_::{DlrrItem, Rtcp, RtcpFb, RtpHeader};
use crate::rtp_::{MediaTime, SenderInfo};
use crate::rtp_::{Mid, Rid, SeqNo};
use crate::util::{Schedule, already_happened};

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
mod tx_queues;

use tx_queues::TxQueues;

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

    /// O(1) index of receive stream SSRCs per `Mid`.
    rx_by_mid: HashMap<Mid, Vec<Ssrc>>,

    /// O(1) index of transmit stream SSRCs per `Mid`.
    tx_by_mid: HashMap<Mid, Vec<Ssrc>>,

    /// Incremental cache of non-empty and padding-eligible transmit queue states.
    tx_queues: TxQueues,

    /// Lazy-evicting schedule of periodic SR (`is_tx = true`) and RR (`is_tx = false`) deadlines.
    feedback_schedule: Schedule<(Ssrc, bool)>,

    /// Lazy-evicting schedule of receive-stream pause-check deadlines.
    pause_schedule: Schedule<Ssrc>,

    /// Cached result of `streams_rx.values().any(|s| s.nack_enabled())`.
    any_nack_enabled: Option<bool>,

    /// Conservative sticky flags to skip empty scans across `streams_rx` and `streams_tx`.
    has_rx_requests: bool,
    has_paused_events: bool,
    has_sender_feedback: bool,
    has_keyframe_requests: bool,
    has_remb_requests: bool,

    /// Non-media padding source. Its sequence counter survives media changes.
    probe_tx: StreamTx,
    probe_media: Option<(Mid, Pt)>,

    /// Local SSRC used before we got any StreamTx. This is used for RTCP if we don't
    /// have any reasonable value to use.
    default_ssrc_tx: Ssrc,

    /// We need to report all RR/SR for a Mid together in one RTCP. These dynamic
    /// sets are reused so we don't allocate on every handle_timeout.
    mids_to_report: HashSet<Mid>,
    tx_mids_to_report: HashSet<Mid>,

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
            rx_by_mid: Default::default(),
            tx_by_mid: Default::default(),
            tx_queues: TxQueues::default(),
            feedback_schedule: Schedule::default(),
            pause_schedule: Schedule::default(),
            any_nack_enabled: None,
            has_rx_requests: false,
            has_paused_events: false,
            has_sender_feedback: false,
            has_keyframe_requests: false,
            has_remb_requests: false,
            probe_tx: StreamTx::new_probe(mtu_warn),
            probe_media: None,
            default_ssrc_tx: 0.into(), // this will be changed
            mids_to_report: HashSet::with_capacity(10),
            tx_mids_to_report: HashSet::with_capacity(10),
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
        let mut inserted = false;
        let stream = self.streams_rx.entry(ssrc).or_insert_with(|| {
            inserted = true;
            StreamRx::new(ssrc, midrid, suppress_nack, self.pause_threshold)
        });

        let had_rtx = stream.rtx().is_some();
        if let Some(rtx) = rtx {
            stream.maybe_reset_rtx(rtx);
        }

        if inserted {
            self.rx_by_mid.entry(midrid.mid()).or_default().push(ssrc);
        }

        let gained_first_rtx = !inserted && !had_rtx && stream.rtx().is_some();
        if (inserted || gained_first_rtx) && !ssrc.is_probe() {
            self.feedback_schedule
                .push(already_happened(), (ssrc, false));
        }

        self.any_nack_enabled = None;
        self.has_rx_requests = true;
        stream
    }

    pub fn remove_stream_rx(&mut self, ssrc: Ssrc) -> bool {
        let stream = self.streams_rx.remove(&ssrc);
        let existed = stream.is_some();
        if let Some(stream) = stream {
            remove_mid_ssrc(&mut self.rx_by_mid, stream.mid(), ssrc);
            self.feedback_schedule.remove(&(ssrc, false));
            self.pause_schedule.remove(&ssrc);
            self.any_nack_enabled = None;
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
        let mut inserted = false;
        let stream = self.streams_tx.entry(ssrc).or_insert_with(|| {
            inserted = true;
            StreamTx::new(ssrc, rtx, midrid, self.enable_stats, self.mtu_warn)
        });
        if inserted {
            self.tx_by_mid.entry(midrid.mid()).or_default().push(ssrc);
        }
        self.tx_queues.mark_dirty(ssrc, stream);
        stream
    }

    pub fn remove_stream_tx(&mut self, ssrc: Ssrc) -> bool {
        let Some(stream) = self.streams_tx.remove(&ssrc) else {
            return false;
        };
        remove_mid_ssrc(&mut self.tx_by_mid, stream.mid(), ssrc);
        self.feedback_schedule.remove(&(ssrc, true));
        self.tx_queues.remove(ssrc);
        true
    }

    pub(crate) fn reset_stream_tx(
        &mut self,
        midrid: MidRid,
        new_ssrc: Ssrc,
        new_rtx: Option<Ssrc>,
    ) -> Option<&mut StreamTx> {
        let map_key = self.find_tx_key_by_midrid(midrid)?;
        let stream = self.streams_tx.get_mut(&map_key)?;

        // Don't change to the same SSRC
        if stream.ssrc() == new_ssrc {
            return None;
        }

        // If the stream has an RTX SSRC, New RTX must be provided and differ.
        // But it is allowed to start or turn off RTX.
        if stream.rtx().is_some() && stream.rtx() == new_rtx {
            return None;
        }

        // Reset the stream with the new SSRC and RTX
        stream.reset_ssrc(new_ssrc, new_rtx);
        self.tx_queues.mark_dirty(map_key, stream);
        self.feedback_schedule
            .push(already_happened(), (map_key, true));

        self.streams_tx.get_mut(&map_key)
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
            self.tx_queues.mark_dirty(ssrc, stream);
        }
    }

    pub fn stream_rx(&mut self, ssrc: &Ssrc) -> Option<&mut StreamRx> {
        let stream = self.streams_rx.get_mut(ssrc)?;
        self.any_nack_enabled = None;
        self.has_rx_requests = true;
        Some(stream)
    }

    pub(crate) fn stream_rx_for_rtp(&mut self, ssrc: &Ssrc) -> Option<&mut StreamRx> {
        let stream = self.streams_rx.get_mut(ssrc)?;
        // A paused stream has no pause check, and a reduced threshold can pull
        // the next deadline earlier. Push a placeholder so the schedule reads the
        // authoritative deadline back once `update_register()` runs.
        let is_paused = stream.paused_at().is_none();
        if is_paused || stream.pause_threshold_reduced() {
            self.pause_schedule.push(already_happened(), *ssrc);
        }
        if is_paused {
            self.any_nack_enabled = None;
            self.has_paused_events = true;
        }
        Some(stream)
    }

    pub(crate) fn handle_rtcp_rx(&mut self, now: Instant, fb: RtcpFb) {
        let Some(stream) = self.streams_rx.get_mut(&fb.ssrc()) else {
            return;
        };
        if matches!(fb, RtcpFb::SenderInfo(_)) {
            self.has_sender_feedback = true;
        }
        stream.handle_rtcp(now, fb);
    }

    pub(crate) fn handle_rtcp_tx(&mut self, now: Instant, fb: RtcpFb) {
        let ssrc = fb.ssrc();
        let Some(stream) = self.streams_tx.get_mut(&ssrc) else {
            return;
        };
        match fb {
            RtcpFb::Nack(..) => {
                // Only NACK can enqueue resends and change `QueueState`.
                self.tx_queues.mark_dirty(ssrc, stream);
            }
            RtcpFb::SrReq(_) => {
                self.feedback_schedule
                    .push(already_happened(), (ssrc, true));
            }
            RtcpFb::Pli(_) | RtcpFb::Fir(_) => self.has_keyframe_requests = true,
            RtcpFb::Remb(_) => self.has_remb_requests = true,
            _ => {}
        }
        stream.handle_rtcp(now, fb);
    }

    pub fn stream_tx(&mut self, ssrc: &Ssrc) -> Option<&mut StreamTx> {
        let stream = self.streams_tx.get_mut(ssrc)?;
        self.tx_queues.mark_dirty(*ssrc, stream);
        Some(stream)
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
        let streams_tx = &self.streams_tx;
        let streams_rx = &self.streams_rx;
        self.feedback_schedule.peek_verified(|(ssrc, is_tx)| {
            if is_tx {
                streams_tx.get(&ssrc).map(|s| s.sender_report_at(i))
            } else if !ssrc.is_probe() {
                streams_rx.get(&ssrc).map(|s| s.receiver_report_at(i))
            } else {
                None
            }
        })
    }

    pub(crate) fn paused_at(&mut self) -> Option<Instant> {
        let streams_rx = &self.streams_rx;
        self.pause_schedule
            .peek_verified(|ssrc| streams_rx.get(&ssrc).and_then(|s| s.paused_at()))
    }

    pub(crate) fn send_stream(&self) -> Option<Instant> {
        let any_need_timeout = self
            .tx_queues
            .dirty_ssrcs()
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

    pub(crate) fn handle_timeout<'a>(
        &mut self,
        now: Instant,
        sender_ssrc: Ssrc,
        do_nack: bool,
        media_by_mid: impl Fn(Mid) -> &'a Media,
        config: StreamTimeoutConfig<'a>,
        feedback: &mut VecDeque<Rtcp>,
    ) {
        let StreamTimeoutConfig { codecs, intervals } = config;

        self.mids_to_report.clear(); // Clear for checking StreamRx.
        self.tx_mids_to_report.clear();
        while let Some((ssrc, is_tx)) = self.feedback_schedule.pop_due(now, |(ssrc, is_tx)| {
            if is_tx {
                self.streams_tx
                    .get(&ssrc)
                    .map(|s| s.sender_report_at(intervals))
            } else if !ssrc.is_probe() {
                self.streams_rx
                    .get(&ssrc)
                    .map(|s| s.receiver_report_at(intervals))
            } else {
                None
            }
        }) {
            if is_tx {
                if let Some(s) = self.streams_tx.get(&ssrc) {
                    self.tx_mids_to_report.insert(s.mid());
                }
            } else if let Some(s) = self.streams_rx.get(&ssrc) {
                self.mids_to_report.insert(s.mid());
            }
        }

        let rr_due = !self.mids_to_report.is_empty();
        if do_nack || self.has_rx_requests {
            for (&ssrc, stream) in &mut self.streams_rx {
                if self.has_rx_requests {
                    stream.maybe_create_keyframe_request(sender_ssrc, feedback);
                    stream.maybe_create_remb_request(sender_ssrc, feedback);
                }

                // All StreamRx belonging to the same Mid are reported together.
                if rr_due && self.mids_to_report.contains(&stream.mid()) {
                    stream.create_rr_and_update(now, sender_ssrc, feedback);
                    if !ssrc.is_probe() {
                        self.feedback_schedule
                            .push(stream.receiver_report_at(intervals), (ssrc, false));
                    }
                }

                if do_nack {
                    stream.maybe_create_nack(now, sender_ssrc, feedback);
                }
            }
            self.has_rx_requests = false;
            if do_nack {
                self.any_nack_enabled = None;
            }
        } else if rr_due {
            // All StreamRx belonging to the same Mid are reported together.
            for mid in &self.mids_to_report {
                let Some(ssrcs) = self.rx_by_mid.get(mid) else {
                    continue;
                };
                for &ssrc in ssrcs {
                    let Some(stream) = self.streams_rx.get_mut(&ssrc) else {
                        continue;
                    };
                    stream.create_rr_and_update(now, sender_ssrc, feedback);
                    if !ssrc.is_probe() {
                        self.feedback_schedule
                            .push(stream.receiver_report_at(intervals), (ssrc, false));
                    }
                }
            }
        }

        let mut any_paused = false;
        while let Some(ssrc) = self.pause_schedule.pop_due(now, |ssrc| {
            self.streams_rx.get(&ssrc).and_then(|s| s.paused_at())
        }) {
            if let Some(stream) = self.streams_rx.get_mut(&ssrc) {
                any_paused |= stream.handle_timeout(now);
            }
        }
        if any_paused {
            self.has_paused_events = true;
            self.any_nack_enabled = None;
        }

        // All StreamTx belonging to the same Mid are reported together.
        for mid in &self.tx_mids_to_report {
            let Some(ssrcs) = self.tx_by_mid.get(mid) else {
                continue;
            };
            for &ssrc in ssrcs {
                let Some(stream) = self.streams_tx.get_mut(&ssrc) else {
                    continue;
                };
                stream.create_sr_and_update(now, feedback);
                self.feedback_schedule
                    .push(stream.sender_report_at(intervals), (ssrc, true));
            }
        }

        for &ssrc in self.tx_queues.dirty_ssrcs() {
            let Some(stream) = self.streams_tx.get_mut(&ssrc) else {
                continue;
            };
            let mid = stream.mid();

            // Finding the first (main) PT that also has RTX for the Media is expensive,
            // this closure is run only when needed.
            // The unwrap is okay because we cannot have StreamTx with a Mid without the corresponding Media.
            let get_media = || (media_by_mid(mid), codecs);

            if stream.handle_timeout(now, get_media) {
                self.feedback_schedule
                    .push(stream.sender_report_at(intervals), (ssrc, true));
            }
        }

        if now > self.rx_lookup_at() {
            self.rx_lookup
                .retain(|_, l| now - l.last_used <= RX_LOOKUP_EXPIRY);
            self.last_rx_lookup_cleanup = now;
        }
    }

    pub(crate) fn poll_keyframe_request(&mut self) -> Option<KeyframeRequest> {
        if !self.has_keyframe_requests {
            return None;
        }
        let req = self.streams_tx.values_mut().find_map(|s| {
            let kind = s.poll_keyframe_request()?;
            Some(KeyframeRequest {
                mid: s.mid(),
                rid: s.rid(),
                kind,
            })
        });
        if req.is_none() {
            self.has_keyframe_requests = false;
        }
        req
    }

    pub(crate) fn poll_sender_feedback(&mut self) -> Option<SenderFeedback> {
        if !self.has_sender_feedback {
            return None;
        }
        let feedback = self.streams_rx.values_mut().find_map(|s| {
            let (sender_info, at) = s.poll_sender_info()?;

            Some(SenderFeedback {
                mid: s.mid(),
                rid: s.rid(),
                received_at: at,
                sender_info,
            })
        });
        if feedback.is_none() {
            self.has_sender_feedback = false;
        }
        feedback
    }

    pub(crate) fn poll_remb_request(&mut self) -> Option<(Mid, Bitrate)> {
        if !self.has_remb_requests {
            return None;
        }
        let req = self
            .streams_tx
            .values_mut()
            .find_map(|s| s.poll_remb_request().map(|b| (s.mid(), b)));
        if req.is_none() {
            self.has_remb_requests = false;
        }
        req
    }

    pub(crate) fn poll_stream_paused(&mut self) -> Option<StreamPaused> {
        if !self.has_paused_events {
            return None;
        }
        let paused = self.streams_rx.values_mut().find_map(|s| s.poll_paused());
        if paused.is_none() {
            self.has_paused_events = false;
        }
        paused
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
    pub(crate) fn set_probe_media(&mut self, media: Option<(Mid, Pt)>) {
        if media == self.probe_media {
            return;
        }
        self.probe_tx.reset_buffers();
        if let Some((mid, pt)) = media {
            self.probe_tx.set_probe_media(mid, pt);
        }
        self.probe_media = media;
        self.tx_queues.invalidate_probe_eligibility();
    }

    pub(crate) fn invalidate_probe_eligibility(&mut self) {
        self.tx_queues.invalidate_probe_eligibility();
    }

    pub(crate) fn send_queue_states(
        &mut self,
        now: Instant,
        can_probe: impl FnMut(Mid, Pt) -> bool,
    ) -> impl Iterator<Item = QueueState> {
        // Snapshot each dirty stream once, preferring media/RTX padding over the
        // fallback. No extra stream or retransmission-queue scan is needed.
        let probe_active = self.probe_media.is_some();
        self.tx_queues
            .refresh(now, &mut self.streams_tx, probe_active, can_probe);
        let probe_queue = self.probe_media.map(|_| {
            let mut queue = self.probe_tx.queue_state(now);
            queue.midrid = MidRid(MID_PROBE, None);
            queue.use_for_padding = !self.tx_queues.has_media_padding();
            queue
        });
        let probe_queue = probe_queue.filter(|q| q.snapshot.packet_count > 0 || q.use_for_padding);
        self.tx_queues.iter(probe_queue)
    }

    pub(crate) fn stream_tx_by_midrid(&mut self, midrid: MidRid) -> Option<&mut StreamTx> {
        if midrid == MidRid(MID_PROBE, None) {
            self.probe_media?;
            return Some(&mut self.probe_tx);
        }
        let ssrc = self.find_tx_key_by_midrid(midrid)?;
        let stream = self.streams_tx.get_mut(&ssrc)?;
        self.tx_queues.mark_dirty(ssrc, stream);
        Some(stream)
    }

    fn find_tx_key_by_midrid(&self, midrid: MidRid) -> Option<Ssrc> {
        let ssrcs = self.tx_by_mid.get(&midrid.mid())?;
        ssrcs.iter().copied().find(|ssrc| {
            self.streams_tx
                .get(ssrc)
                .is_some_and(|s| s.is_midrid(midrid))
        })
    }

    pub(crate) fn stream_rx_by_midrid(&mut self, midrid: MidRid) -> Option<&mut StreamRx> {
        let ssrc = self.find_rx_key_by_midrid(midrid)?;
        let stream = self.streams_rx.get_mut(&ssrc)?;
        self.any_nack_enabled = None;
        self.has_rx_requests = true;
        Some(stream)
    }

    pub(crate) fn stream_rx_by_midrid_ref(&self, midrid: MidRid) -> Option<&StreamRx> {
        let ssrc = self.find_rx_key_by_midrid(midrid)?;
        self.streams_rx.get(&ssrc)
    }

    fn find_rx_key_by_midrid(&self, midrid: MidRid) -> Option<Ssrc> {
        let ssrcs = self.rx_by_mid.get(&midrid.mid())?;
        ssrcs.iter().copied().find(|ssrc| {
            self.streams_rx
                .get(ssrc)
                .is_some_and(|s| s.is_midrid(midrid))
        })
    }

    pub(crate) fn remove_streams_by_mid(&mut self, mid: Mid) {
        if let Some(ssrcs) = self.tx_by_mid.remove(&mid) {
            for ssrc in ssrcs {
                self.streams_tx.remove(&ssrc);
                self.feedback_schedule.remove(&(ssrc, true));
                self.tx_queues.remove(ssrc);
            }
        }
        if let Some(ssrcs) = self.rx_by_mid.remove(&mid) {
            for ssrc in ssrcs {
                self.streams_rx.remove(&ssrc);
                self.feedback_schedule.remove(&(ssrc, false));
                self.pause_schedule.remove(&ssrc);
            }
            self.any_nack_enabled = None;
        }
        self.rx_lookup.retain(|_, v| v.mid != mid);
    }

    /// An iterator over all the rx streams for a given mid.
    pub(crate) fn streams_rx_by_mid(&mut self, mid: Mid) -> impl Iterator<Item = &mut StreamRx> {
        self.streams_rx.values_mut().filter(move |s| s.mid() == mid)
    }

    pub(crate) fn reset_buffers_tx(&mut self, mid: Mid) {
        let Some(ssrcs) = self.tx_by_mid.get(&mid) else {
            return;
        };
        for &ssrc in ssrcs {
            if let Some(stream) = self.streams_tx.get_mut(&ssrc) {
                stream.reset_buffers();
                self.tx_queues.mark_dirty(ssrc, stream);
            }
        }
    }

    pub(crate) fn reset_buffers_rx(
        &mut self,
        mid: Mid,
        max_seq_lookup: impl Fn(Ssrc) -> Option<SeqNo>,
    ) {
        self.any_nack_enabled = None;
        for s in self.streams_rx_by_mid(mid) {
            s.reset_buffers(&max_seq_lookup);
        }
    }

    pub(crate) fn change_stream_rx_ssrc(&mut self, ssrc_from: Ssrc, ssrc_to: Ssrc) -> bool {
        self.any_nack_enabled = None;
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
            let mid = to_change.mid();
            let paused_at = to_change.paused_at();

            remove_mid_ssrc(&mut self.rx_by_mid, mid, ssrc_from);
            self.feedback_schedule.remove(&(ssrc_from, false));
            self.pause_schedule.remove(&ssrc_from);

            // Reinsert under new SSRC key.
            self.streams_rx.insert(ssrc_to, to_change);
            let ssrcs = self.rx_by_mid.entry(mid).or_default();
            if !ssrcs.contains(&ssrc_to) {
                ssrcs.push(ssrc_to);
            }
            if !ssrc_to.is_probe() {
                self.feedback_schedule
                    .push(already_happened(), (ssrc_to, false));
            }
            if let Some(at) = paused_at {
                self.pause_schedule.push(at, ssrc_to);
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
    }

    fn stream_rx_by_ssrc_or_rtx(&self, ssrc: Ssrc) -> Option<&StreamRx> {
        self.streams_rx
            .values()
            .find(|s| s.ssrc() == ssrc || s.rtx() == Some(ssrc))
    }

    /// Whether any receive stream currently needs NACK reports (see [`StreamRx::nack_enabled`]).
    pub(crate) fn any_nack_enabled(&mut self) -> bool {
        *self
            .any_nack_enabled
            .get_or_insert_with(|| self.streams_rx.values().any(|s| s.nack_enabled()))
    }

    fn rx_lookup_at(&self) -> Instant {
        self.last_rx_lookup_cleanup + RX_LOOKUP_CLEANUP_INTERVAL
    }
}

fn remove_mid_ssrc(by_mid: &mut HashMap<Mid, Vec<Ssrc>>, mid: Mid, ssrc: Ssrc) {
    let Some(ssrcs) = by_mid.get_mut(&mid) else {
        return;
    };
    if let Some(pos) = ssrcs.iter().position(|&s| s == ssrc) {
        ssrcs.swap_remove(pos);
    }
    if ssrcs.is_empty() {
        by_mid.remove(&mid);
    }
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
mod tests {
    use super::*;
    use crate::media::MediaKind;
    use crate::rtp_::Frequency;

    #[test]
    fn repeated_reset_stream_tx_schedules_sr_under_stored_key() {
        let now = Instant::now();
        let intervals = RtcpReportIntervals {
            audio: Duration::from_secs(5),
            video: Duration::from_secs(1),
        };
        let codecs = CodecConfig::new_with_defaults();
        let exts = crate::rtp_::ExtensionMap::standard();
        let media_a = Media::from_direct_api("a".into(), 0, MediaKind::Video, exts.clone());
        let media_b = Media::from_direct_api("b".into(), 1, MediaKind::Video, exts);
        let medias = [media_a, media_b];

        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        streams.declare_stream_tx(10.into(), None, MidRid("a".into(), None));
        streams.declare_stream_tx(20.into(), None, MidRid("b".into(), None));

        let mut fb = VecDeque::new();
        let lookup = |mid| medias.iter().find(|m| m.mid() == mid).unwrap();
        let cfg = || StreamTimeoutConfig {
            codecs: &codecs,
            intervals,
        };
        // First timeout initializes both streams and sends their initial SRs.
        streams.handle_timeout(now, 10.into(), false, lookup, cfg(), &mut fb);
        streams.handle_timeout(now, 10.into(), false, lookup, cfg(), &mut fb);
        fb.clear();

        // Reset stream A twice (10 -> 11 -> 12) while stream B's SR is still in the future.
        assert!(
            streams
                .reset_stream_tx(MidRid("a".into(), None), 11.into(), None)
                .is_some()
        );
        streams.handle_timeout(
            now + Duration::from_millis(10),
            10.into(),
            false,
            lookup,
            cfg(),
            &mut fb,
        );
        fb.clear();

        assert!(
            streams
                .reset_stream_tx(MidRid("a".into(), None), 12.into(), None)
                .is_some()
        );
        assert!(
            streams.regular_feedback_at(intervals).unwrap() <= now + Duration::from_millis(10),
            "second reset must surface immediate SR ahead of stream B"
        );
    }

    #[test]
    fn existing_stream_rx_acquiring_rtx_surfaces_earlier_rr_deadline() {
        let now = Instant::now();
        let intervals = RtcpReportIntervals {
            audio: Duration::from_secs(5),
            video: Duration::from_secs(1),
        };
        let codecs = CodecConfig::new_with_defaults();
        let lookup = |_mid| -> &Media { unreachable!() };
        let cfg = || StreamTimeoutConfig {
            codecs: &codecs,
            intervals,
        };

        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        // Two audio-like streams (no RTX -> 5s RR interval); stream 2 has a later baseline.
        streams.expect_stream_rx(1.into(), None, MidRid("a".into(), None), true);
        let mut fb = VecDeque::new();
        streams.handle_timeout(now, 99.into(), false, lookup, cfg(), &mut fb);
        streams.expect_stream_rx(2.into(), None, MidRid("b".into(), None), true);
        streams.handle_timeout(
            now + Duration::from_secs(2),
            99.into(),
            false,
            lookup,
            cfg(),
            &mut fb,
        );
        // Stream 1 is due at now+5s; stream 2 is due at now+7s.
        assert_eq!(
            streams.regular_feedback_at(intervals),
            Some(now + Duration::from_secs(5))
        );

        // Stream 2 acquires its first RTX SSRC -> its RR interval drops from 5s to 1s (now+3s).
        streams.expect_stream_rx(2.into(), Some(22.into()), MidRid("b".into(), None), false);
        assert_eq!(
            streams.regular_feedback_at(intervals),
            Some(now + Duration::from_secs(3))
        );
    }

    #[test]
    fn reduced_pause_threshold_surfaces_earlier_deadline() {
        let now = Instant::now();
        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        streams.expect_stream_rx(1.into(), None, MidRid("a".into(), None), true);
        streams.expect_stream_rx(2.into(), None, MidRid("b".into(), None), true);

        let hdr = RtpHeader::default();
        streams
            .stream_rx_for_rtp(&1.into())
            .unwrap()
            .update_register(now, &hdr, Frequency::NINETY_KHZ, false, 1.into(), false);
        streams
            .stream_rx_for_rtp(&2.into())
            .unwrap()
            .update_register(
                now + Duration::from_millis(100),
                &hdr,
                Frequency::NINETY_KHZ,
                false,
                1.into(),
                false,
            );
        assert_eq!(streams.paused_at(), Some(now + Duration::from_millis(1500)));

        // Shrink stream 2's pause threshold to 200ms while stream 1 stays at the root (1500ms).
        streams
            .stream_rx(&2.into())
            .unwrap()
            .set_pause_threshold(Duration::from_millis(200));
        streams
            .stream_rx_for_rtp(&2.into())
            .unwrap()
            .update_register(
                now + Duration::from_millis(200),
                &hdr,
                Frequency::NINETY_KHZ,
                false,
                2.into(),
                false,
            );
        assert_eq!(streams.paused_at(), Some(now + Duration::from_millis(400)));
    }
}
