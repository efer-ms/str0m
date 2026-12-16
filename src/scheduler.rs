//! Global timer scheduler owned by [`Rtc`][crate::Rtc] (#1008-style prototype).
//!
//! Mutation paths invalidate the smallest [`TimerScope`] whose timers may have
//! changed. When `Rtc::poll_timeout()` recomputes the next deadline, it drains
//! those invalidations and asks each affected scope to arm its current timers.
//!
//! Singletons use fixed slots; per-stream / per-media timers live in a
//! `BinaryHeap` paired with a latest-deadline map so rearming and removal are
//! O(log N) with lazy eviction of superseded entries.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::time::Instant;

use crate::pacer::PacerReason;
use crate::rtp_::{Mid, Ssrc};
use crate::stats::{CandidatePairStats, CandidateStats, StatsSnapshot};
use crate::util::already_happened;
use crate::{Reason, Rtc, RtcError};

/// A precisely identified timer within an [`Rtc`][crate::Rtc].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Timer {
    Dtls,
    Ice,
    Sctp,
    Channel,
    Stats,
    Feedback,
    SenderReport(Ssrc),
    ReceiverReport(Ssrc),
    KeyframeRequest(Ssrc),
    RembRequest(Ssrc),
    Nack,
    Twcc,
    PauseCheck(Ssrc),
    SendStream(Ssrc),
    Packetize(Mid),
    ReceiveReorder(Mid),
    Pacer,
    BweDelayControl,
    BweProbeControl,
    BweProbeEstimator,
    RxLookupCleanup,
}

const SINGLETON_TIMERS: [Timer; 13] = [
    Timer::Dtls,
    Timer::Ice,
    Timer::Sctp,
    Timer::Channel,
    Timer::Stats,
    Timer::Feedback,
    Timer::Nack,
    Timer::Twcc,
    Timer::Pacer,
    Timer::BweDelayControl,
    Timer::BweProbeControl,
    Timer::BweProbeEstimator,
    Timer::RxLookupCleanup,
];

impl Timer {
    pub(crate) fn scope(self) -> TimerScope {
        match self {
            Timer::Dtls => TimerScope::Dtls,
            Timer::Ice => TimerScope::Ice,
            Timer::Sctp => TimerScope::Sctp,
            Timer::Channel => TimerScope::Channel,
            Timer::Stats => TimerScope::Stats,
            Timer::Feedback | Timer::Nack | Timer::Twcc => TimerScope::Session,
            Timer::SenderReport(ssrc) | Timer::SendStream(ssrc) => TimerScope::StreamTx(ssrc),
            Timer::ReceiverReport(ssrc)
            | Timer::KeyframeRequest(ssrc)
            | Timer::RembRequest(ssrc)
            | Timer::PauseCheck(ssrc) => TimerScope::StreamRx(ssrc),
            Timer::Packetize(mid) | Timer::ReceiveReorder(mid) => TimerScope::Media(mid),
            Timer::Pacer => TimerScope::Pacer,
            Timer::BweDelayControl | Timer::BweProbeControl | Timer::BweProbeEstimator => {
                TimerScope::Bwe
            }
            Timer::RxLookupCleanup => TimerScope::Streams,
        }
    }
}

/// Fixed storage for timers that have exactly one identity per [`Rtc`].
#[derive(Debug, Default)]
struct SingletonTimers {
    dtls: Option<Instant>,
    ice: Option<Instant>,
    sctp: Option<Instant>,
    channel: Option<Instant>,
    stats: Option<Instant>,
    feedback: Option<Instant>,
    nack: Option<Instant>,
    twcc: Option<Instant>,
    pacer: Option<Instant>,
    bwe_delay_control: Option<Instant>,
    bwe_probe_control: Option<Instant>,
    bwe_probe_estimator: Option<Instant>,
    rx_lookup_cleanup: Option<Instant>,
}

impl SingletonTimers {
    fn slot(&self, timer: Timer) -> Option<&Option<Instant>> {
        match timer {
            Timer::Dtls => Some(&self.dtls),
            Timer::Ice => Some(&self.ice),
            Timer::Sctp => Some(&self.sctp),
            Timer::Channel => Some(&self.channel),
            Timer::Stats => Some(&self.stats),
            Timer::Feedback => Some(&self.feedback),
            Timer::Nack => Some(&self.nack),
            Timer::Twcc => Some(&self.twcc),
            Timer::Pacer => Some(&self.pacer),
            Timer::BweDelayControl => Some(&self.bwe_delay_control),
            Timer::BweProbeControl => Some(&self.bwe_probe_control),
            Timer::BweProbeEstimator => Some(&self.bwe_probe_estimator),
            Timer::RxLookupCleanup => Some(&self.rx_lookup_cleanup),
            _ => None,
        }
    }

    fn slot_mut(&mut self, timer: Timer) -> Option<&mut Option<Instant>> {
        match timer {
            Timer::Dtls => Some(&mut self.dtls),
            Timer::Ice => Some(&mut self.ice),
            Timer::Sctp => Some(&mut self.sctp),
            Timer::Channel => Some(&mut self.channel),
            Timer::Stats => Some(&mut self.stats),
            Timer::Feedback => Some(&mut self.feedback),
            Timer::Nack => Some(&mut self.nack),
            Timer::Twcc => Some(&mut self.twcc),
            Timer::Pacer => Some(&mut self.pacer),
            Timer::BweDelayControl => Some(&mut self.bwe_delay_control),
            Timer::BweProbeControl => Some(&mut self.bwe_probe_control),
            Timer::BweProbeEstimator => Some(&mut self.bwe_probe_estimator),
            Timer::RxLookupCleanup => Some(&mut self.rx_lookup_cleanup),
            _ => None,
        }
    }

    fn arm(&mut self, timer: Timer, at: Option<Instant>) -> bool {
        let Some(slot) = self.slot_mut(timer) else {
            return false;
        };
        *slot = at;
        true
    }

    fn next(&self) -> Option<(Instant, Timer)> {
        SINGLETON_TIMERS
            .iter()
            .filter_map(|&timer| self.slot(timer).copied().flatten().map(|at| (at, timer)))
            .min()
    }

    fn is_singleton(&self, timer: Timer) -> bool {
        self.slot(timer).is_some()
    }

    fn take(&mut self, timer: Timer) -> Option<Instant> {
        self.slot_mut(timer).and_then(Option::take)
    }

    #[cfg(all(debug_assertions, feature = "_internal_test_exports"))]
    fn entries(&self) -> impl Iterator<Item = (Timer, Instant)> + '_ {
        SINGLETON_TIMERS
            .iter()
            .filter_map(|&timer| self.slot(timer).copied().flatten().map(|at| (timer, at)))
    }

    #[cfg(all(debug_assertions, feature = "_internal_test_exports"))]
    fn deadline(&self, timer: Timer) -> Option<Instant> {
        self.slot(timer).copied().flatten()
    }
}

/// A component whose timers must be recomputed before the next timeout is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimerScope {
    All,
    Dtls,
    Ice,
    IceNow,
    Sctp,
    Channel,
    Stats,
    Session,
    Streams,
    StreamTx(Ssrc),
    StreamRx(Ssrc),
    Media(Mid),
    Pacer,
    Bwe,
}

#[derive(Debug)]
pub(crate) struct Scheduler {
    singletons: SingletonTimers,
    /// Min-heap of scoped timers; superseded entries are discarded lazily via `deadlines`.
    queued: BinaryHeap<Reverse<(Instant, Timer)>>,
    /// Authoritative current deadline for each live scoped timer.
    deadlines: HashMap<Timer, Instant>,
    pacer_reason: PacerReason,
    invalidated: Vec<TimerScope>,
}

impl Scheduler {
    pub(crate) fn new() -> Self {
        Self {
            singletons: SingletonTimers::default(),
            queued: BinaryHeap::new(),
            deadlines: HashMap::new(),
            pacer_reason: PacerReason::Handle,
            invalidated: vec![TimerScope::All],
        }
    }

    pub(crate) fn arm(&mut self, timer: Timer, at: Instant) {
        if self.singletons.arm(timer, Some(at)) {
            return;
        }
        if self.deadlines.get(&timer) == Some(&at) {
            return;
        }
        self.deadlines.insert(timer, at);
        self.queued.push(Reverse((at, timer)));
    }

    pub(crate) fn disarm(&mut self, timer: Timer) {
        if self.singletons.arm(timer, None) {
            return;
        }
        self.deadlines.remove(&timer);
    }

    pub(crate) fn arm_opt(&mut self, timer: Timer, at: Option<Instant>) {
        match at {
            Some(at) => self.arm(timer, at),
            None => self.disarm(timer),
        }
    }

    pub(crate) fn arm_pacer(&mut self, at: Option<Instant>, reason: PacerReason) {
        self.pacer_reason = reason;
        self.arm_opt(Timer::Pacer, at);
    }

    pub(crate) fn next(&mut self) -> Option<(Instant, Timer)> {
        let queued = self.peek_queued();
        let singleton = self.singletons.next();
        queued.into_iter().chain(singleton).min()
    }

    fn peek_queued(&mut self) -> Option<(Instant, Timer)> {
        while let Some(&Reverse((at, timer))) = self.queued.peek() {
            if self.deadlines.get(&timer) == Some(&at) {
                return Some((at, timer));
            }
            self.queued.pop();
        }
        None
    }

    pub(crate) fn reason(&self, timer: Timer) -> Reason {
        match timer {
            Timer::Dtls => Reason::DTLS,
            Timer::Ice => Reason::Ice,
            Timer::Sctp => Reason::Sctp,
            Timer::Channel => Reason::Channel,
            Timer::Stats => Reason::Stats,
            Timer::Feedback
            | Timer::SenderReport(_)
            | Timer::ReceiverReport(_)
            | Timer::KeyframeRequest(_)
            | Timer::RembRequest(_)
            | Timer::RxLookupCleanup => Reason::Feedback,
            Timer::Nack => Reason::Nack,
            Timer::Twcc => Reason::Twcc,
            Timer::PauseCheck(_) => Reason::PauseCheck,
            Timer::SendStream(_) => Reason::SendStream,
            Timer::Packetize(_) => Reason::Packetize,
            Timer::ReceiveReorder(_) => Reason::ReceiveReorder,
            Timer::Pacer => Reason::Pacer(self.pacer_reason),
            Timer::BweDelayControl => Reason::BweDelayControl,
            Timer::BweProbeControl => Reason::BweProbeControl,
            Timer::BweProbeEstimator => Reason::BweProbeEstimator,
        }
    }

    pub(crate) fn invalidate(&mut self, scope: TimerScope) {
        invalidate(&mut self.invalidated, scope);
    }

    pub(crate) fn pop_invalidated(&mut self) -> Option<TimerScope> {
        self.invalidated.pop()
    }

    pub(crate) fn poll_with_invalidations(
        &mut self,
        now: Instant,
    ) -> (PollTimers<'_>, Invalidations<'_>) {
        (
            PollTimers {
                now,
                singletons: &mut self.singletons,
                queued: &mut self.queued,
                deadlines: &mut self.deadlines,
            },
            Invalidations {
                invalidated: &mut self.invalidated,
            },
        )
    }

    pub(crate) fn poll_timeout(rtc: &mut Rtc) {
        while let Some(scope) = rtc.scheduler.pop_invalidated() {
            let s = &mut rtc.scheduler;
            match scope {
                TimerScope::All => {
                    s.deadlines.clear();
                    s.queued.clear();
                    s.arm_opt(Timer::Dtls, rtc.next_dtls_timeout);
                    let ice_at = rtc.ice.poll_timeout().unwrap_or_else(already_happened);
                    s.arm(Timer::Ice, ice_at);
                    s.arm_opt(Timer::Sctp, rtc.sctp.poll_timeout());
                    s.arm_opt(Timer::Channel, rtc.chan.poll_timeout(&rtc.sctp));
                    let stats_at = rtc.stats.as_mut().and_then(|st| st.poll_timeout());
                    s.arm_opt(Timer::Stats, stats_at);
                    rtc.session.poll_timeout_all(s);
                }
                TimerScope::Dtls => s.arm_opt(Timer::Dtls, rtc.next_dtls_timeout),
                TimerScope::Ice => s.arm_opt(Timer::Ice, rtc.ice.poll_timeout()),
                TimerScope::IceNow => s.arm(Timer::Ice, already_happened()),
                TimerScope::Sctp => s.arm_opt(Timer::Sctp, rtc.sctp.poll_timeout()),
                TimerScope::Channel => s.arm_opt(Timer::Channel, rtc.chan.poll_timeout(&rtc.sctp)),
                TimerScope::Stats => {
                    let stats_at = rtc.stats.as_mut().and_then(|st| st.poll_timeout());
                    s.arm_opt(Timer::Stats, stats_at);
                }
                TimerScope::Session => rtc.session.poll_timeout_scope(s),
                TimerScope::Pacer => rtc.session.poll_pacer_timeout(s),
                TimerScope::Bwe => rtc.session.poll_bwe_timeout(s),
                TimerScope::Streams => rtc.session.poll_streams_timeout(s),
                TimerScope::StreamTx(ssrc) => rtc.session.poll_stream_tx_timeout(ssrc, s),
                TimerScope::StreamRx(ssrc) => rtc.session.poll_stream_rx_timeout(ssrc, s),
                TimerScope::Media(mid) => rtc.session.poll_media_timeout(mid, s),
            }
        }

        #[cfg(all(debug_assertions, feature = "_internal_test_exports"))]
        Self::assert_complete(rtc);
    }

    pub(crate) fn handle_timeout(rtc: &mut Rtc) -> Result<(), RtcError> {
        // Recompute any pending invalidations before checking which timers are due.
        Self::poll_timeout(rtc);

        let now = rtc.last_now;
        let mut stats_due = false;
        let mut sctp_due = false;
        let mut channel_due = false;
        let mut ice_due = false;

        let mut due = Vec::new();
        {
            let (timers, mut i) = rtc.scheduler.poll_with_invalidations(now);
            for timer in timers {
                i.invalidate(timer.scope());
                due.push(timer);
            }
        }

        for timer in due {
            match timer {
                Timer::Dtls => {
                    if rtc.next_dtls_timeout.is_some_and(|at| now >= at) {
                        let _ = rtc.dtls.handle_timeout(now);
                        rtc.next_dtls_timeout = None;
                        rtc.scheduler.invalidate(TimerScope::Dtls);
                    }
                }
                Timer::Ice => ice_due = true,
                Timer::Sctp => sctp_due = true,
                Timer::Channel => channel_due = true,
                Timer::Stats => stats_due = true,
                Timer::Pacer
                | Timer::BweDelayControl
                | Timer::BweProbeControl
                | Timer::BweProbeEstimator => {}
                Timer::Feedback
                | Timer::SenderReport(_)
                | Timer::ReceiverReport(_)
                | Timer::KeyframeRequest(_)
                | Timer::RembRequest(_)
                | Timer::Nack
                | Timer::Twcc
                | Timer::PauseCheck(_)
                | Timer::SendStream(_)
                | Timer::Packetize(_)
                | Timer::ReceiveReorder(_)
                | Timer::RxLookupCleanup => {
                    let Rtc {
                        session, scheduler, ..
                    } = rtc;
                    session.handle_timer(now, timer, scheduler)?;
                }
            }
        }

        if ice_due {
            rtc.ice.handle_timeout(now);
            drop(rtc.readiness.wake());
            rtc.scheduler.invalidate(TimerScope::Ice);
        }

        if sctp_due {
            let Rtc {
                sctp,
                readiness,
                scheduler,
                ..
            } = rtc;
            sctp.handle_timeout(now, &mut readiness.wake());
            scheduler.invalidate(TimerScope::Sctp);
        }

        if channel_due {
            let Rtc {
                chan,
                sctp,
                readiness,
                scheduler,
                ..
            } = rtc;
            chan.handle_timeout(now, sctp, &mut readiness.wake());
            scheduler.invalidate(TimerScope::Channel);
            scheduler.invalidate(TimerScope::Sctp);
        }

        // Keep existing pacer + BWE step whenever time moves forward, matching #1008.
        {
            let Rtc {
                session,
                readiness,
                scheduler,
                ..
            } = rtc;
            session.handle_pacer_and_bwe_timeout(now, &mut readiness.wake(), scheduler);
        }

        if stats_due
            || rtc
                .stats
                .as_ref()
                .is_some_and(|st| st.poll_timeout().is_none())
        {
            if let Some(stats) = &mut rtc.stats {
                let wants = stats.wants_timeout(now);
                rtc.scheduler.invalidate(TimerScope::Stats);
                if wants {
                    let mut snapshot = StatsSnapshot::new(now);
                    snapshot.peer_rx = rtc.peer_bytes_rx;
                    snapshot.peer_tx = rtc.peer_bytes_tx;
                    let current_round_trip_time = rtc.ice.nominated_pair_rtt();
                    let total_round_trip_time =
                        rtc.ice.nominated_pair_total_rtt().unwrap_or_default();
                    let responses_received =
                        rtc.ice.nominated_pair_responses_received().unwrap_or(0);
                    snapshot.selected_candidate_pair =
                        rtc.send_addr.as_ref().map(|s| CandidatePairStats {
                            protocol: s.proto,
                            local: CandidateStats { addr: s.source },
                            remote: CandidateStats {
                                addr: s.destination,
                            },
                            current_round_trip_time,
                            total_round_trip_time,
                            responses_received,
                        });
                    rtc.session.visit_stats(now, &mut snapshot);
                    drop(rtc.readiness.wake());
                    stats.do_handle_timeout(&mut snapshot);
                    rtc.scheduler.invalidate(TimerScope::Stats);
                }
            }
        }

        Ok(())
    }

    #[cfg(all(debug_assertions, feature = "_internal_test_exports"))]
    fn assert_complete(rtc: &mut Rtc) {
        assert!(
            rtc.scheduler.invalidated.is_empty(),
            "timeout recomputation must be drained before Output::Timeout"
        );

        let mut expected = Scheduler::new();
        expected.invalidated.clear();
        expected.arm_opt(Timer::Dtls, rtc.next_dtls_timeout);
        expected.arm_opt(Timer::Ice, rtc.ice.poll_timeout());
        expected.arm_opt(Timer::Sctp, rtc.sctp.poll_timeout());
        expected.arm_opt(Timer::Channel, rtc.chan.poll_timeout(&rtc.sctp));
        let stats_at = rtc.stats.as_mut().and_then(|st| st.poll_timeout());
        expected.arm_opt(Timer::Stats, stats_at);
        rtc.session.poll_timeout_all(&mut expected);

        for (timer, expected_at) in expected.entries() {
            let Some(actual_at) = rtc.scheduler.deadline(timer) else {
                panic!("missing timer: {timer:?} at {expected_at:?}");
            };
            assert!(
                actual_at <= expected_at,
                "timer {timer:?} is too late: actual={actual_at:?}, expected={expected_at:?}"
            );
        }
    }

    #[cfg(all(debug_assertions, feature = "_internal_test_exports"))]
    fn entries(&self) -> impl Iterator<Item = (Timer, Instant)> + '_ {
        self.singletons
            .entries()
            .chain(self.deadlines.iter().map(|(&timer, &at)| (timer, at)))
    }

    #[cfg(all(debug_assertions, feature = "_internal_test_exports"))]
    fn deadline(&self, timer: Timer) -> Option<Instant> {
        if self.singletons.is_singleton(timer) {
            self.singletons.deadline(timer)
        } else {
            self.deadlines.get(&timer).copied()
        }
    }
}

pub(crate) struct PollTimers<'a> {
    now: Instant,
    singletons: &'a mut SingletonTimers,
    queued: &'a mut BinaryHeap<Reverse<(Instant, Timer)>>,
    deadlines: &'a mut HashMap<Timer, Instant>,
}

impl Iterator for PollTimers<'_> {
    type Item = Timer;

    fn next(&mut self) -> Option<Self::Item> {
        let queued = loop {
            let Some(&Reverse((at, timer))) = self.queued.peek() else {
                break None;
            };
            if self.deadlines.get(&timer) == Some(&at) {
                break Some((at, timer));
            }
            self.queued.pop();
        };
        let singleton = self.singletons.next();
        let (at, timer) = queued.into_iter().chain(singleton).min()?;
        if at > self.now {
            return None;
        }

        if self.singletons.is_singleton(timer) {
            let removed = self.singletons.take(timer);
            debug_assert_eq!(removed, Some(at));
        } else {
            let removed = self.queued.pop();
            debug_assert_eq!(removed, Some(Reverse((at, timer))));
            self.deadlines.remove(&timer);
        }
        Some(timer)
    }
}

pub(crate) struct Invalidations<'a> {
    invalidated: &'a mut Vec<TimerScope>,
}

impl Invalidations<'_> {
    pub(crate) fn invalidate(&mut self, scope: TimerScope) {
        invalidate(self.invalidated, scope);
    }
}

fn invalidate(invalidated: &mut Vec<TimerScope>, scope: TimerScope) {
    if !invalidated.contains(&scope) {
        invalidated.push(scope);
    }
}
