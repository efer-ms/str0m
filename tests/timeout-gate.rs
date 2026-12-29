//! In RTP mode, a timeout before any report, NACK or TWCC deadline only stamps the packets
//! written since the last timeout, drives BWE and updates the pacer with the send streams that
//! changed. An SFU that hands every written packet to `handle_input(Input::Timeout)` then pays
//! for the streams it wrote to, not for every stream of the connection.
//!
//! Debug builds check each such timeout against a full pass: the saved deadlines against fresh
//! ones, and the pacer's queue states against a snapshot of every stream.

use std::collections::HashMap;
use std::time::Duration;

use str0m::bwe::Bitrate;
use str0m::media::{MediaKind, Mid};
use str0m::rtp::{RtpWrite, Ssrc};
use str0m::{Event, Input, Rtc, RtcError};

mod common;
use common::{connect_l_r_with_rtc, init_crypto_default, init_log, progress};

const STREAMS: u32 = 12;

#[test]
fn many_streams_with_a_timeout_per_write_and_a_null_pacer() -> Result<(), RtcError> {
    many_streams_with_a_timeout_per_write(None)
}

#[test]
fn many_streams_with_a_timeout_per_write_and_a_leaky_bucket_pacer() -> Result<(), RtcError> {
    many_streams_with_a_timeout_per_write(Some(Bitrate::mbps(5)))
}

fn many_streams_with_a_timeout_per_write(bwe: Option<Bitrate>) -> Result<(), RtcError> {
    init_log();
    init_crypto_default();

    let now = std::time::Instant::now();
    let rtc1 = Rtc::builder().set_rtp_mode(true).enable_bwe(bwe).build(now);
    let rtc2 = Rtc::builder().set_rtp_mode(true).build(now);
    let (mut l, mut r) = connect_l_r_with_rtc(rtc1, rtc2);

    let streams: Vec<(Mid, Ssrc)> = (0..STREAMS)
        .map(|i| (format!("v{i}").as_str().into(), (1000 + i).into()))
        .collect();
    for &(mid, ssrc) in &streams {
        l.direct_api().declare_media(mid, MediaKind::Video);
        l.direct_api().declare_stream_tx(ssrc, None, mid, None);
        r.direct_api().declare_media(mid, MediaKind::Video);
        r.direct_api().expect_stream_rx(ssrc, None, mid, None);
    }
    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;
    let pt = l.params_vp8().pt();

    // 50 packets/s of 500 bytes on each stream, each write followed by a timeout like an SFU
    // forwarding a packet.
    let mut written = 0_u64;
    let gated_before = l.rtc._gated_timeouts();
    let mut write_at = l.last;
    let stop_writing = l.last + Duration::from_secs(5);
    while l.duration() < Duration::from_secs(7) {
        if l.last >= write_at && l.last < stop_writing {
            for (i, &(_, ssrc)) in streams.iter().enumerate() {
                let at = l.last;
                let seq_no = (written / STREAMS as u64 + 1 + i as u64 * 1_000).into();
                l.direct_api()
                    .stream_tx(&ssrc)
                    .unwrap()
                    .write_rtp(RtpWrite::new(
                        pt,
                        seq_no,
                        90 * written as u32,
                        at,
                        [7_u8; 500],
                    ));
                l.rtc.handle_input(Input::Timeout(at))?;
                written += 1;
            }
            write_at += Duration::from_millis(20);
        }
        progress(&mut l, &mut r)?;
    }

    // The receiver's reports carry RRTRs, and its audio and RTCP arrive between writes, so not
    // every timeout can be gated, but most must be.
    let gated = l.rtc._gated_timeouts() - gated_before;
    assert!(
        gated * 2 > written,
        "only {gated} of {written} timeouts after a write skipped the stream scans"
    );

    let mut received: HashMap<Ssrc, u64> = HashMap::new();
    let mut reported: HashMap<Mid, u64> = HashMap::new();
    for (_, event) in &r.events {
        match event {
            Event::RtpPacket(p) => *received.entry(p.header.ssrc).or_default() += 1,
            Event::SenderFeedback(f) => *reported.entry(f.mid).or_default() += 1,
            _ => {}
        }
    }

    assert_eq!(
        received.values().sum::<u64>(),
        written,
        "every written packet arrives"
    );
    for &(mid, ssrc) in &streams {
        assert_eq!(received[&ssrc], written / STREAMS as u64, "stream {ssrc:?}");
        assert!(
            reported.get(&mid).copied().unwrap_or(0) >= 3,
            "sender reports keep coming on {mid:?}: {reported:?}"
        );
    }

    Ok(())
}
