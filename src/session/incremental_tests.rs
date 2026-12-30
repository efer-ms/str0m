use super::*;
use crate::RtcConfig;
use crate::poll::Readiness;
use crate::rtp_::RtcpPacket;

fn rtp_session_with_videos(mids: &[(&str, u32)]) -> Session {
    let mut cfg = RtcConfig::new().set_rtp_mode(true).enable_bwe(None);
    cfg.codec_config().clear();
    cfg.codec_config().enable_vp8(true);
    let mut session = Session::new(&cfg);
    for (idx, &(mid_str, ssrc)) in mids.iter().enumerate() {
        let mid: Mid = mid_str.into();
        let exts = session.exts.cloned_with_type(false);
        session.add_media(Media::from_direct_api(
            mid,
            idx,
            crate::media::MediaKind::Video,
            exts,
        ));
        session
            .streams
            .declare_stream_tx(ssrc.into(), None, MidRid(mid, None));
    }
    session
}

fn key_session(session: &mut Session) {
    let crypto = crate::crypto::test_default_provider();
    let profile = SrtpProfile::AEAD_AES_128_GCM;
    let mat = KeyingMaterial::new(&vec![0; profile.keying_material_len()]);
    session.set_keying_material(mat, crypto, profile, true);
}

#[test]
fn pre_dtls_write_drains_after_keys_arrive() {
    let mut session = rtp_session_with_videos(&[("v0", 10)]);
    let pt = session.codec_config.params()[0].pt();
    let now = Instant::now();

    session
        .streams
        .stream_tx(&10.into())
        .unwrap()
        .write_rtp(crate::rtp::RtpWrite::new(
            pt,
            1.into(),
            9000,
            now,
            [1, 2, 3],
        ));
    let mut readiness = Readiness::idle();
    session.handle_timeout(now, &mut readiness.wake()).unwrap();
    assert!(session.poll_datagram(now).is_none());

    key_session(&mut session);
    let later = now + Duration::from_millis(10);
    session
        .handle_timeout(later, &mut readiness.wake())
        .unwrap();
    let mut datagrams = 0;
    while session.poll_datagram(later).is_some() {
        datagrams += 1;
    }
    assert!(datagrams >= 1, "queued packet must drain once keys arrive");
    assert!(
        session
            .streams
            .stream_tx_ref(&10.into())
            .unwrap()
            .queue_info()
            .is_some()
    );
}

#[test]
fn idle_stream_is_not_recomputed_on_unrelated_send() {
    let mut session = rtp_session_with_videos(&[("v0", 10), ("v1", 20)]);
    key_session(&mut session);
    let pt = session.codec_config.params()[0].pt();
    let t0 = Instant::now();
    let mut readiness = Readiness::idle();

    session.handle_timeout(t0, &mut readiness.wake()).unwrap();
    while session.poll_datagram(t0).is_some() {}
    let v0_before = session
        .streams
        .stream_tx_ref(&10.into())
        .unwrap()
        .queue_info()
        .unwrap()
        .created_at();
    assert_eq!(v0_before, t0);

    let t1 = t0 + Duration::from_millis(20);
    session
        .streams
        .stream_tx(&20.into())
        .unwrap()
        .write_rtp(crate::rtp::RtpWrite::new(pt, 1.into(), 9000, t1, [7, 8, 9]));
    session.handle_timeout(t1, &mut readiness.wake()).unwrap();
    assert_eq!(
        session
            .streams
            .stream_tx_ref(&20.into())
            .unwrap()
            .queue_info()
            .unwrap()
            .packet_count(),
        1
    );
    let mut sent = 0;
    while session.poll_datagram(t1).is_some() {
        sent += 1;
    }
    assert!(sent >= 1);

    let v0_after = session
        .streams
        .stream_tx_ref(&10.into())
        .unwrap()
        .queue_info()
        .unwrap()
        .created_at();
    let v1_after = session
        .streams
        .stream_tx_ref(&20.into())
        .unwrap()
        .queue_info()
        .unwrap()
        .created_at();
    assert_eq!(
        v0_after, t0,
        "untouched idle stream should not be resnapshotted"
    );
    assert_eq!(v1_after, t1, "active stream should refresh its snapshot");

    // Next timeout must refresh the drained stream's queue_info to empty while
    // still leaving the untouched idle stream alone.
    let t2 = t1 + Duration::from_millis(20);
    session.handle_timeout(t2, &mut readiness.wake()).unwrap();
    let v0_t2 = session
        .streams
        .stream_tx_ref(&10.into())
        .unwrap()
        .queue_info()
        .unwrap();
    let v1_t2 = session
        .streams
        .stream_tx_ref(&20.into())
        .unwrap()
        .queue_info()
        .unwrap();
    assert_eq!(v0_t2.created_at(), t0);
    assert_eq!(v1_t2.created_at(), t2);
    assert_eq!(v1_t2.packet_count(), 0);
    assert_eq!(v1_t2.first_unsent(), None);

    // Once drained and refreshed, subsequent timeouts leave the now-idle stream alone.
    let t3 = t2 + Duration::from_millis(20);
    session.handle_timeout(t3, &mut readiness.wake()).unwrap();
    assert_eq!(
        session
            .streams
            .stream_tx_ref(&20.into())
            .unwrap()
            .queue_info()
            .unwrap()
            .created_at(),
        t2
    );
}

#[test]
fn poll_event_flags_rearm_on_pli_and_direction_change() {
    let now = Instant::now();
    let mut session = Session::new(&RtcConfig::default());
    key_session(&mut session);
    let mid: Mid = "v0".into();
    let exts = session.exts.cloned_with_type(false);
    session.add_media(Media::from_direct_api(
        mid,
        0,
        crate::media::MediaKind::Video,
        exts,
    ));
    session
        .streams
        .declare_stream_tx(10.into(), None, MidRid(mid, None));

    // Drain initial MediaAdded event so all event flags clear to false.
    assert!(matches!(
        session.poll_event(),
        Some(Event::MediaAdded(added)) if added.mid == mid
    ));
    assert!(session.poll_event().is_none());
    assert!(!session.has_media_events);
    assert!(!session.has_tx_events);
    assert!(!session.has_rx_events);

    // Changing direction must rearm media events and emit MediaChanged.
    assert!(session.set_direction(mid, Direction::RecvOnly));
    assert!(matches!(
        session.poll_event(),
        Some(Event::MediaChanged(c)) if c.mid == mid && c.direction == Direction::RecvOnly
    ));
    assert!(session.poll_event().is_none());
    assert!(!session.has_media_events);

    // Incoming PLI must rearm TX events and emit KeyframeRequest.
    let pli = Pli {
        sender_ssrc: 1.into(),
        ssrc: 10.into(),
    };
    let mut buf = vec![0x80, 201, 0, 1, 0, 0, 0, 1];
    let mut pkt = [0u8; 64];
    let len = pli.write_to(&mut pkt);
    buf.extend_from_slice(&pkt[..len]);
    let protected = session
        .srtp_tx
        .as_mut()
        .unwrap()
        .protect_rtcp(&buf, Vec::new());
    let mut readiness = Readiness::idle();
    session.handle_rtcp_receive(now, &protected, &mut readiness.wake());

    assert!(matches!(
        session.poll_event(),
        Some(Event::KeyframeRequest(req)) if req.mid == mid && req.kind == KeyframeRequestKind::Pli
    ));
    assert!(session.poll_event().is_none());
    assert!(!session.has_tx_events);
}

#[test]
fn sr_req_invalidates_cached_sr_deadline() {
    let mut session = rtp_session_with_videos(&[("v0", 10)]);
    key_session(&mut session);

    let now = Instant::now();
    let mut readiness = Readiness::idle();
    session.handle_timeout(now, &mut readiness.wake()).unwrap();
    session.handle_timeout(now, &mut readiness.wake()).unwrap();
    while session.poll_datagram(now).is_some() {}
    let (cached_at, _) = session.poll_timeout();
    assert!(cached_at.is_some_and(|t| t > now));

    let sr_req = SrReq {
        sender_ssrc: 1.into(),
        ssrc: 10.into(),
    };
    let mut buf = vec![0x80, 201, 0, 1, 0, 0, 0, 1];
    let mut pkt = [0u8; 64];
    let len = sr_req.write_to(&mut pkt);
    buf.extend_from_slice(&pkt[..len]);
    let protected = session
        .srtp_tx
        .as_mut()
        .unwrap()
        .protect_rtcp(&buf, Vec::new());
    let later = now + Duration::from_millis(50);
    session.handle_rtcp_receive(later, &protected, &mut readiness.wake());

    let (due_at, reason) = session.poll_timeout();
    assert_eq!(reason, Reason::Feedback);
    assert!(due_at.is_some_and(|t| t <= later));
}

#[test]
fn expect_stream_rx_arms_keyframe_request_scheduling() {
    let mut session = rtp_session_with_videos(&[("v0", 10)]);
    key_session(&mut session);
    let now = Instant::now();
    let mut readiness = Readiness::idle();

    // Prime and drain initial timers so has_rx_requests is false.
    session.handle_timeout(now, &mut readiness.wake()).unwrap();
    while session.poll_datagram(now).is_some() {}

    session
        .streams
        .expect_stream_rx(99.into(), None, MidRid("v0".into(), None), false)
        .request_keyframe(KeyframeRequestKind::Pli);

    let (due_at, reason) = session.poll_timeout();
    assert_eq!(reason, Reason::Feedback);
    assert!(due_at.is_some_and(|t| t <= now));

    let later = now + Duration::from_millis(10);
    session
        .handle_timeout(later, &mut readiness.wake())
        .unwrap();
    assert!(
        session
            .feedback_tx
            .iter()
            .any(|r| matches!(r, Rtcp::Pli(p) if p.ssrc == 99.into())),
        "keyframe request queued via expect_stream_rx must emit PLI"
    );
}

#[test]
fn rtp_receive_preserves_rx_caches_and_update_receive_recovery_is_readonly() {
    let mut cfg = RtcConfig::new().set_rtp_mode(false).enable_bwe(None);
    cfg.codec_config().clear();
    cfg.codec_config().enable_vp8(true);
    let mut session = Session::new(&cfg);
    key_session(&mut session);

    let mid: Mid = "v0".into();
    let exts = session.exts.cloned_with_type(false);
    session.add_media(Media::from_direct_api(
        mid,
        0,
        crate::media::MediaKind::Video,
        exts,
    ));
    session
        .streams
        .expect_stream_rx(77.into(), None, MidRid(mid, None), false);
    let pt = session.codec_config.params()[0].pt();

    let t0 = Instant::now();
    let mut readiness = Readiness::idle();
    session.handle_timeout(t0, &mut readiness.wake()).unwrap();
    while session.poll_datagram(t0).is_some() {}
    let _ = session.poll_timeout();
    assert_eq!(session.streams.rx_cache_state(), (true, true, false));

    // Send a protected RTP packet with a seq gap (seq 1 then seq 3) so both
    // steady-state RTP reception and a frame-mode recovery candidate are exercised.
    let make_pkt = |session: &mut Session, seq: u16, ts: u32| {
        let header = RtpHeader {
            payload_type: pt,
            sequence_number: seq,
            timestamp: ts,
            ssrc: 77.into(),
            marker: true,
            ..Default::default()
        };
        let mut buf = vec![0u8; 32];
        let n = header.write_to(&mut buf, &session.exts);
        buf.truncate(n);
        // Minimal valid VP8 keyframe/interframe payload descriptor + 1 byte.
        buf.extend_from_slice(&[0x10, 0x00, 0x01, 0x02]);
        session
            .srtp_tx
            .as_mut()
            .unwrap()
            .protect_rtp(&buf, &header, seq as u64, Vec::new())
    };

    // First packet unpauses the new receive stream: RR cache stays clean
    // and has_rx_requests stays false, while any_nack_enabled invalidates on unpause
    // and paused_at reflects the exact new deadline.
    let pkt1 = make_pkt(&mut session, 1, 9000);
    let t1 = t0 + Duration::from_millis(20);
    session.handle_rtp_receive(t1, &pkt1, &mut readiness.wake());
    assert_eq!(
        session.streams.rx_cache_state(),
        (true, false, false),
        "unpausing RTP receive must only invalidate any_nack_enabled"
    );
    assert_eq!(
        session.streams.paused_at(),
        Some(t1 + Duration::from_millis(1500))
    );
    let _ = session.poll_timeout();
    assert_eq!(session.streams.rx_cache_state(), (true, true, false));
    // Drain frame 1 so frame 3 leaves a missing-seq gap (seq 2) at the head.
    assert!(session.poll_event_fallible(t1).unwrap().is_some());

    // Steady-state RTP receive (with a seq gap to create a recovery candidate)
    // must keep all receive caches clean, advance paused_at exactly, and never
    // arm has_rx_requests.
    let pkt3 = make_pkt(&mut session, 3, 12000);
    let t2 = t1 + Duration::from_millis(20);
    session.handle_rtp_receive(t2, &pkt3, &mut readiness.wake());
    assert_eq!(
        session.streams.rx_cache_state(),
        (true, true, false),
        "steady-state RTP receive must keep RR/NACK caches clean and not arm has_rx_requests"
    );
    assert_eq!(
        session.streams.paused_at(),
        Some(t2 + Duration::from_millis(1500))
    );

    // Frame-mode recovery query must actually observe a recovery candidate,
    // stay read-only, and preserve all RX caches.
    assert!(
        session.medias[0]
            .receive_buffers()
            .any(|(_, buf)| buf.recovery_candidate().is_some()),
        "expected a frame-mode recovery candidate after seq gap"
    );
    session.update_receive_recovery();
    assert_eq!(
        session.streams.rx_cache_state(),
        (true, true, false),
        "update_receive_recovery must not invalidate RX caches or arm has_rx_requests"
    );
}

#[test]
fn renegotiation_refreshes_padding_with_unchanged_probe_binding() {
    use crate::bwe_::{ProbeClusterConfig, ProbeKind};

    let now = Instant::now();
    let mut session = rtp_session_with_videos(&[("a", 10), ("b", 20)]);
    key_session(&mut session);
    let pt = session.codec_config.params()[0].pt();
    session.medias[1].set_remote_pts(vec![pt]);
    session.streams.remove_stream_tx(20.into());
    session
        .streams
        .declare_stream_tx(20.into(), Some(21.into()), MidRid("b".into(), None));
    session
        .streams
        .stream_tx(&10.into())
        .unwrap()
        .write_rtp(crate::rtp::RtpWrite::new(
            pt,
            1.into(),
            9000,
            now,
            [1, 2, 3],
        ));
    session
        .handle_timeout(now, &mut Readiness::idle().wake())
        .unwrap();
    session.pacer = PacerImpl::leaky_bucket(Bitrate::mbps(1));
    session.pacer.start_probe(ProbeClusterConfig::new(
        0.into(),
        Bitrate::kbps(300),
        ProbeKind::Initial,
    ));
    let binding = session.probe_media();
    assert_eq!(binding, Some(("a".into(), pt)));
    session.update_queue_state(now, binding);
    let PacerImpl::LeakyBucket(pacer) = &session.pacer else {
        unreachable!()
    };
    assert!(pacer.has_media_padding());

    session.medias[1].set_direction(Direction::Inactive);
    session.mark_media_events();
    assert_eq!(session.probe_media(), binding);
    session.update_queue_state(now, binding);
    let PacerImpl::LeakyBucket(pacer) = &session.pacer else {
        unreachable!()
    };
    assert!(!pacer.has_media_padding());
}

#[test]
fn pre_dtls_churn_only_keeps_live_streams_pending() {
    let mut session = rtp_session_with_videos(&[("a", 10), ("b", 20)]);
    let now = Instant::now();
    let pt = session.codec_config.params()[0].pt();
    session
        .streams
        .stream_tx(&10.into())
        .unwrap()
        .write_rtp(crate::rtp::RtpWrite::new(
            pt,
            1.into(),
            9000,
            now,
            [1, 2, 3],
        ));

    let mid = MidRid("b".into(), None);
    for id in 21..121 {
        session.streams.declare_stream_tx(id.into(), None, mid);
        session.streams.remove_stream_tx(id.into());
        session.streams.remove_streams_by_mid(mid.mid());
        session.streams.declare_stream_tx(20.into(), None, mid);
    }
    assert_eq!(session.streams.pending_tx_count(), 2);
    session.streams.remove_stream_tx(20.into());
    session
        .handle_timeout(now, &mut Readiness::idle().wake())
        .unwrap();
    assert_eq!(session.streams.pending_tx_count(), 1);
    assert!(session.poll_datagram(now).is_none());

    key_session(&mut session);
    let later = now + Duration::from_millis(10);
    session
        .handle_timeout(later, &mut Readiness::idle().wake())
        .unwrap();
    assert_eq!(session.streams.pending_tx_count(), 0);
    assert!(session.poll_packet(later).is_some());
}

#[test]
fn consecutive_probes_do_not_share_fallback_padding() {
    use crate::bwe_::{ProbeClusterConfig, ProbeKind};

    let now = Instant::now();
    let mut session = rtp_session_with_videos(&[("a", 10)]);
    key_session(&mut session);
    session.bwe = Some(Bwe::new(Bitrate::mbps(1)));
    session.pacer = PacerImpl::leaky_bucket(Bitrate::mbps(1));
    let first = ProbeClusterConfig::new(10.into(), Bitrate::mbps(4), ProbeKind::Initial);
    let second = ProbeClusterConfig::new(11.into(), Bitrate::kbps(300), ProbeKind::Initial);
    session.pacer.start_probe(first);
    session.pacer.start_probe(second);
    let binding = session.probe_media();
    session.update_queue_state(now, binding);
    assert!(session.poll_packet(now).is_some());
    let remaining = session.streams.probe_queue_state(now, true).snapshot;
    assert!(remaining.packet_count > 0);

    // Media completes the first cluster before the fallback burst drains.
    for _ in 1..first.min_packet_count() {
        session
            .pacer
            .register_send(now, first.target_bytes(), MidRid("a".into(), None));
    }
    assert_eq!(session.pacer.active_cluster(), Some(second.cluster()));
    let next = session.handle_timeout_bwe(now);
    assert_eq!(next, binding);
    session.update_queue_state(now, next);
    assert!(session.poll_packet(now).is_some());
    assert_eq!(
        session
            .streams
            .probe_queue_state(now, true)
            .snapshot
            .packet_count,
        0
    );
}
