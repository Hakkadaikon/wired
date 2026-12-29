#include "app/http3/server/sendsess/sendsess.h"

#include "test.h"

/* Taking slices in order and recording each send raises the in-flight
 * count; the queue drains front to back. */
static void test_sendsess_take_and_track(void) {
  u8                bytes[25];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 25, 10);
  CHECK(wired_sendsess_inflight(&s) == 0);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(sl.offset == 0 && sl.len == 10);
  CHECK(wired_sendsess_sent(&s, &sl, 5, 0) == 1);
  CHECK(wired_sendsess_inflight(&s) == 1);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 6, 0) == 1);
  CHECK(wired_sendsess_inflight(&s) == 2);
}

/* An ACK range consumes exactly the in-flight packets it covers; packet
 * numbers outside every logged entry change nothing. */
static void test_sendsess_ack_consumes(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 5, 0);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 6, 0);
  wired_sendsess_ack(&s, 9, 12); /* unknown pns: no effect */
  CHECK(wired_sendsess_inflight(&s) == 2);
  wired_sendsess_ack(&s, 5, 5);
  CHECK(wired_sendsess_inflight(&s) == 1);
  wired_sendsess_ack(&s, 0, 20);
  CHECK(wired_sendsess_inflight(&s) == 0);
}

/* done fires only when everything was sent AND acknowledged, exactly once
 * (the session deactivates). */
static void test_sendsess_done_only_after_all_acked(void) {
  u8                bytes[15];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 15, 10);
  CHECK(wired_sendsess_done(&s) == 0); /* nothing sent yet */
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 0, 0);
  CHECK(wired_sendsess_done(&s) == 0); /* tail unsent */
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 1, 0);
  CHECK(wired_sendsess_done(&s) == 0); /* all sent, none acked */
  wired_sendsess_ack(&s, 0, 1);
  CHECK(wired_sendsess_done(&s) == 1);
  CHECK(wired_sendsess_done(&s) == 0); /* deactivated: fires once */
}

/* Extending a live session behind the same buffer yields the appended
 * bytes as further slices at contiguous offsets, without disturbing the
 * already-taken prefix. */
static void test_sendsess_extend_grows_live_session(void) {
  u8                bytes[8];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 4, 3);
  CHECK(wired_sendsess_take(&s, &sl) && sl.offset == 0 && sl.len == 3);
  CHECK(wired_sendsess_take(&s, &sl) && sl.offset == 3 && sl.len == 1);
  CHECK(wired_sendsess_take(&s, &sl) == 0);
  wired_sendsess_extend(&s, 4);
  CHECK(wired_sendsess_take(&s, &sl) && sl.offset == 4 && sl.len == 3);
  CHECK(wired_sendsess_take(&s, &sl) && sl.offset == 7 && sl.len == 1);
  CHECK(wired_sendsess_take(&s, &sl) == 0);
}

/* Extending after the session fully drained (done consumed the active
 * flag) re-activates it: the appended bytes still deliver and done fires
 * again only once they are acknowledged. */
static void test_sendsess_extend_after_drained_reactivates(void) {
  u8                bytes[6];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 2, 10);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 0, 0);
  wired_sendsess_ack(&s, 0, 0);
  CHECK(wired_sendsess_done(&s) == 1);
  wired_sendsess_extend(&s, 4);
  CHECK(wired_sendsess_done(&s) == 0); /* live again, tail unsent */
  CHECK(wired_sendsess_take(&s, &sl) && sl.offset == 2 && sl.len == 4);
  wired_sendsess_sent(&s, &sl, 1, 0);
  wired_sendsess_ack(&s, 1, 1);
  CHECK(wired_sendsess_done(&s) == 1);
}

/* A requeued (lost) slice is retransmitted before any new slice. */
static void test_sendsess_requeue_first(void) {
  u8                bytes[30];
  wired_sendsess    s;
  wired_sendq_slice sl, lost;
  wired_sendsess_arm(&s, bytes, 30, 10);
  wired_sendsess_take(&s, &lost); /* offset 0 */
  s.requeue[s.requeue_n++] = lost;
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(sl.offset == 0); /* the requeued slice, not offset 10 */
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(sl.offset == 10); /* then the fresh tail */
}

/* Packets at least 3 below the largest acknowledged that are still in
 * flight are declared lost and moved to the requeue (RFC 9002 6.1.1); the
 * requeued slice goes out again while acknowledged ones never do. */
static void test_sendsess_threshold_declares_lost(void) {
  u8                bytes[50];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 50, 10);
  for (u64 pn = 0; pn < 5; pn++) { /* pns 0..4 in flight */
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, pn, 0) == 1);
  }
  wired_sendsess_ack(&s, 4, 4); /* largest acked 4: pns 0,1 are <= 4-3 */
  {
    wired_sendsess_lost_slice lost[4] = {0};
    CHECK(wired_sendsess_detect_lost(&s, 4, 0, 0, lost, 4) == 2);
    /* the lost packet numbers are reported (for the caller's qlog) */
    CHECK(
        (lost[0].pn == 0 && lost[1].pn == 1) ||
        (lost[0].pn == 1 && lost[1].pn == 0));
    /* and each carries its own slice's absolute offset/length/fin */
    CHECK(
        (lost[0].offset == 0 || lost[0].offset == 10) && lost[0].length == 10 &&
        lost[0].fin == 0);
  }
  CHECK(s.requeue_n == 2);
  CHECK(wired_sendsess_inflight(&s) == 2); /* pns 2,3 remain in flight */
  /* the lost slice retransmits (requeue first), never an acked one */
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(sl.offset == 10 || sl.offset == 0); /* one of the lost slices */
  /* below-threshold in-flight packets are untouched */
  CHECK(wired_sendsess_detect_lost(&s, 4, 0, 0, 0, 0) == 0);
}

/* RFC 9002 7.3.1: a loss only starts a new recovery period when the lost
 * packet was sent after the previous one began, so the caller needs each
 * lost slice's own SEND time (not the detection time) to gate cc_on_loss.
 * Every reported slice carries it; a detect pass declaring nothing leaves
 * the caller's array untouched; equal send times all read that one value
 * (their max is the value itself). */
static void test_sendsess_lost_slice_carries_sent_ms(void) {
  u8                bytes[50];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 50, 10);
  for (u64 pn = 0; pn < 5; pn++) { /* pns 0..4, all sent at t=300 */
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, pn, 300) == 1);
  }
  wired_sendsess_ack(&s, 4, 4); /* pns 0,1 trip the packet threshold */
  {
    wired_sendsess_lost_slice lost[4] = {0};
    CHECK(wired_sendsess_detect_lost(&s, 4, 0, 0, lost, 4) == 2);
    CHECK(lost[0].sent_ms == 300 && lost[1].sent_ms == 300);
    /* nothing further lost: the array is left untouched */
    lost[0].sent_ms = 777;
    CHECK(wired_sendsess_detect_lost(&s, 4, 0, 0, lost, 4) == 0);
    CHECK(lost[0].sent_ms == 777);
  }
}

/* RFC 9002 6.1.2: the time threshold alone (independent of the packet
 * threshold) can also declare a slice lost -- the two criteria are an OR,
 * not a sequence. pn 4 is only 1 below largest_acked (well under
 * kPacketThreshold=3), so the packet threshold alone would leave it in
 * flight; a large elapsed time past 9/8*srtt must still declare it lost. */
static void test_sendsess_time_threshold_declares_lost_alone(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 4, 0) == 1); /* pn 4 sent at t=0ms */
  wired_sendsess_ack(&s, 5, 5); /* largest_acked=5: pn 4 is only 1 below */
  {
    wired_sendsess_lost_slice lost[1] = {0};
    /* loss_delay=1125us (9/8 * srtt 1000us). at now_ms=2 (2000us
     * elapsed), well past it; packet threshold alone (5-4=1 < 3) would not
     * have caught this. */
    CHECK(wired_sendsess_detect_lost(&s, 5, 2, 1125, lost, 1) == 1);
    CHECK(lost[0].pn == 4);
  }
  CHECK(s.requeue_n == 1);
  CHECK(wired_sendsess_inflight(&s) == 0);
}

/* RFC 9002 6.1: "A packet is declared lost if ... it was sent prior to an
 * acknowledged packet. [...] The acknowledgment indicates that a packet
 * sent later was delivered" -- the time threshold in 6.1.2 is subordinate
 * to this premise, not an independent trigger. pn 4 has NOT been superseded
 * by any later-sent, now-acked packet (largest_acked stays at its pre-arm
 * value of 0, i.e. no ack ever named a pn > 4), so even a huge elapsed time
 * must NOT declare it lost -- only "it's been sitting around a while" with
 * nothing newer proven delivered. */
static void test_sendsess_time_threshold_requires_later_ack(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 4, 0) == 1); /* pn 4 sent at t=0ms */
  /* no ack at all yet: largest_acked passed in is 0, e->pn(4) >= 0 */
  CHECK(wired_sendsess_detect_lost(&s, 0, 100000, 1000, 0, 0) == 0);
  CHECK(wired_sendsess_inflight(&s) == 1);
}

/* REGRESSION (RFC 9002 6.1.1's own "sent prior to an acknowledged packet"
 * premise): largest_acked == pn (nothing sent AFTER pn has been
 * acknowledged, an ack for pn itself doesn't count) must not declare pn
 * lost via the packet threshold, however large kPacketThreshold's own
 * arithmetic might otherwise read on unsigned wraparound. Explicit
 * boundary check for sendsess_lost_eligible's pn < largest_acked cut. */
static void test_sendsess_packet_threshold_requires_later_ack(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 4, 0) == 1);
  /* largest_acked == pn: not "sent prior to an acknowledged packet" */
  CHECK(wired_sendsess_detect_lost(&s, 4, 0, 0, 0, 0) == 0);
  CHECK(wired_sendsess_inflight(&s) == 1);
}

/* loss_delay_us == 0 (no RTT sample yet) must not spuriously satisfy the
 * time threshold -- elapsed >= 0 would otherwise fire on any elapsed time.
 * Same setup as above but loss_delay_us=0: pn 4 must stay in flight. */
static void test_sendsess_time_threshold_skipped_without_rtt_sample(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 4, 0) == 1);
  wired_sendsess_ack(&s, 5, 5);
  CHECK(wired_sendsess_detect_lost(&s, 5, 2, 0, 0, 0) == 0);
  CHECK(wired_sendsess_inflight(&s) == 1);
}

/* wired_sendsess_oldest_sent_ms reports the oldest in-flight slice's send
 * time -- what a caller compares against an RTT-derived PTO deadline before
 * ever calling wired_sendsess_pto_fire, so a session isn't probed before
 * its PTO window has actually elapsed. Nothing in flight (never armed, or
 * fully acked) reports 0/no-op. */
static void test_sendsess_oldest_sent_ms(void) {
  u8                bytes[30];
  wired_sendsess    s;
  wired_sendq_slice sl;
  u64               out = 999;
  wired_sendsess_arm(&s, bytes, 30, 10);
  CHECK(wired_sendsess_oldest_sent_ms(&s, 0, &out) == 0); /* nothing sent yet */
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 0, 1000) == 1);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 1, 1500) == 1);
  CHECK(wired_sendsess_oldest_sent_ms(&s, 0, &out) == 1);
  CHECK(out == 1000);           /* the earlier of the two in-flight sends */
  wired_sendsess_ack(&s, 0, 0); /* the oldest slice is acked... */
  CHECK(wired_sendsess_oldest_sent_ms(&s, 0, &out) == 1);
  CHECK(out == 1500); /* ...so the remaining slice is now the oldest */
  wired_sendsess_ack(&s, 1, 1); /* nothing in flight anymore */
  CHECK(wired_sendsess_oldest_sent_ms(&s, 0, &out) == 0);
}

/* A PTO probe queues copies of the two oldest in-flight slices (smallest
 * pns, RFC 9002 6.2.4: a sender may send up to two probe datagrams) so a
 * lost tail recovers in parallel; RFC 9002 6.2: every probed packet stays
 * in flight, and the probe budget is spent once per fire. */
static void test_sendsess_pto_probes_two_oldest(void) {
  u8                bytes[30];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 30, 10);
  for (u64 pn = 0; pn < 3; pn++) {
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, pn + 7, 0) == 1);
  }
  CHECK(wired_sendsess_pto_fire(&s, 0, 5) == 1);
  CHECK(s.requeue_n == 2);
  CHECK(s.requeue[0].offset == 0);  /* pn 7 carried offset 0: the oldest */
  CHECK(s.requeue[1].offset == 10); /* pn 8: the second-oldest */
  CHECK(wired_sendsess_inflight(&s) == 3);
  CHECK(s.pto_count == 1);
}

/* With exactly one slice in flight the probe requeues just that one and
 * still succeeds -- the two-datagram allowance is a cap, not a demand. */
static void test_sendsess_pto_single_inflight_probes_one(void) {
  u8                bytes[10];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 10, 10);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 0, 0);
  CHECK(wired_sendsess_pto_fire(&s, 0, 5) == 1);
  CHECK(s.requeue_n == 1);
  CHECK(wired_sendsess_inflight(&s) == 1);
  CHECK(s.pto_count == 1);
}

/* While a resend is already queued (a loss or an earlier probe) a fire
 * queues nothing more -- the queued resend is the probe. */
static void test_sendsess_pto_requeue_full_drops_second(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 0, 0);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 1, 0);
  s.requeue_n = 1;
  CHECK(wired_sendsess_pto_fire(&s, 0, 5) == 1);
  CHECK(s.requeue_n == 1);
  CHECK(wired_sendsess_inflight(&s) == 2); /* both still in flight */
}

/* An arriving ACK resets the PTO backoff counter. */
static void test_sendsess_pto_resets_on_ack(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 0, 0);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 1, 0);
  CHECK(wired_sendsess_pto_fire(&s, 0, 5) == 1);
  wired_sendsess_take(&s, &sl); /* re-send both requeued probe slices... */
  wired_sendsess_sent(&s, &sl, 2, 0);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 3, 0);
  CHECK(wired_sendsess_pto_fire(&s, 0, 5) == 1); /* ...so this probes again */
  CHECK(s.pto_count == 2);
  wired_sendsess_ack(&s, 2, 2);
  CHECK(s.pto_count == 0);
}

/* Exhausting the PTO budget reports failure (the caller tears the
 * connection down); with nothing in flight a fire is a harmless no-op. */
static void test_sendsess_pto_exhaustion_fails(void) {
  u8                bytes[10];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 10, 10);
  CHECK(wired_sendsess_pto_fire(&s, 0, 2) == 1); /* nothing in flight: no-op */
  CHECK(s.pto_count == 0);
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 0, 0);
  CHECK(wired_sendsess_pto_fire(&s, 0, 2) == 1); /* probe 1 */
  wired_sendsess_take(&s, &sl);                  /* re-send the probe */
  wired_sendsess_sent(&s, &sl, 1, 0);
  CHECK(wired_sendsess_pto_fire(&s, 0, 2) == 1); /* probe 2 */
  wired_sendsess_take(&s, &sl);
  wired_sendsess_sent(&s, &sl, 2, 0);
  CHECK(wired_sendsess_pto_fire(&s, 0, 2) == 0); /* budget spent: failed */
}

/* peek_ack reports the bytes and newest send time an ACK range would
 * consume, without consuming it; inflight_bytes sums in-flight lens. */
static void test_sendsess_peek_ack_bytes(void) {
  u8                bytes[25];
  wired_sendsess    s;
  wired_sendq_slice sl;
  u64               newest = 0;
  wired_sendsess_arm(&s, bytes, 25, 10);
  wired_sendsess_take(&s, &sl);
  CHECK(wired_sendsess_sent(&s, &sl, 0, 100) == 1); /* 10 bytes, t=100 */
  wired_sendsess_take(&s, &sl);
  CHECK(wired_sendsess_sent(&s, &sl, 1, 200) == 1); /* 10 bytes, t=200 */
  wired_sendsess_take(&s, &sl);
  CHECK(wired_sendsess_sent(&s, &sl, 2, 300) == 1); /* 5 bytes, t=300 */
  CHECK(wired_sendsess_inflight_bytes(&s) == 25);
  CHECK(wired_sendsess_peek_ack(&s, 0, 1, &newest) == 20);
  CHECK(newest == 200);
  CHECK(wired_sendsess_peek_ack(&s, 7, 9, &newest) == 0); /* unknown pns */
  /* peek does not consume: everything still in flight */
  CHECK(wired_sendsess_inflight(&s) == 3);
  wired_sendsess_ack(&s, 0, 1);
  CHECK(wired_sendsess_inflight_bytes(&s) == 5);
}

/* A fresh arm starts at stream base offset 0 (the common, non-streaming
 * case): the absolute offset helper matches the slice's own offset. */
static void test_sendsess_stream_offset_defaults_to_zero(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  wired_sendsess_take(&s, &sl);
  CHECK(wired_sendsess_stream_offset(&s, &sl) == 0);
}

/* wired_sendsess_set_base_offset shifts every subsequent slice's absolute
 * stream offset by the given amount, without touching the slice's own
 * (round-local) offset -- this is how a re-armed round N+1 continues the
 * QUIC stream's absolute byte numbering instead of restarting at 0. */
static void test_sendsess_stream_offset_after_base_set(void) {
  u8                bytes[20];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 20, 10);
  wired_sendsess_set_base_offset(&s, 640 * 1024);
  wired_sendsess_take(&s, &sl);
  CHECK(sl.offset == 0); /* round-local offset is unchanged */
  CHECK(wired_sendsess_stream_offset(&s, &sl) == 640 * 1024);
  wired_sendsess_take(&s, &sl);
  CHECK(sl.offset == 10);
  CHECK(wired_sendsess_stream_offset(&s, &sl) == 640 * 1024 + 10);
}

/* Re-arming for the next round resets active/log/requeue state AND the base
 * offset back to 0 (a fresh arm always starts a session from scratch) -- a
 * streaming round driver must call set_base_offset again after every arm
 * with the cumulative bytes sent so far -- no accidental double count
 * or silent reset losing the accumulated offset. */
static void test_sendsess_stream_offset_explicit_each_round(void) {
  u8                bytes[10];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 10, 10);
  wired_sendsess_set_base_offset(&s, 100);
  wired_sendsess_take(&s, &sl);
  CHECK(wired_sendsess_stream_offset(&s, &sl) == 100);
  /* round 2: re-arm over a fresh buffer, explicitly advance the base by
   * exactly what round 1 sent (100 + 10 == 110) -- no gap, no overlap. */
  wired_sendsess_arm(&s, bytes, 10, 10);
  wired_sendsess_set_base_offset(&s, 110);
  wired_sendsess_take(&s, &sl);
  CHECK(wired_sendsess_stream_offset(&s, &sl) == 110);
}

/* BOUNDARY: once the log holds WIRED_SENDSESS_LOG in-flight entries, one
 * more wired_sendsess_sent must fail (0) and leave in-flight unchanged --
 * the exact condition srvrun_send_stream_slice hits when cwnd outgrows the
 * log (see WIRED_SENDSESS_LOG's own doc comment for why a full log silently
 * drops already-wire-sent packets from tracking rather than refusing to
 * send them). */
static void test_sendsess_log_full_rejects_one_more(void) {
  u8                bytes[(WIRED_SENDSESS_LOG + 1) * 10];
  wired_sendsess    s;
  wired_sendq_slice sl;
  usz               i;
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  for (i = 0; i < WIRED_SENDSESS_LOG; i++) {
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, i, 0) == 1);
  }
  CHECK(wired_sendsess_inflight(&s) == WIRED_SENDSESS_LOG);
  CHECK(wired_sendsess_take(&s, &sl) == 1); /* queue still has more to take */
  CHECK(
      wired_sendsess_sent(&s, &sl, WIRED_SENDSESS_LOG, 0) == 0); /* log full */
  CHECK(wired_sendsess_inflight(&s) == WIRED_SENDSESS_LOG);      /* unchanged */
}

/* The log's real capacity is exactly WIRED_SENDSESS_LOG -- every one
 * of those slots is fillable (regression guard against the constant and
 * the array bound silently drifting apart). */
static void test_sendsess_log_capacity_matches_constant(void) {
  u8                bytes[WIRED_SENDSESS_LOG * 10];
  wired_sendsess    s;
  wired_sendq_slice sl;
  usz               i;
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  for (i = 0; i < WIRED_SENDSESS_LOG; i++) {
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, i, 0) == 1);
  }
  CHECK(wired_sendsess_inflight(&s) == WIRED_SENDSESS_LOG);
}

/* Send the next n slices of s as packets from pn on. */
static void sendsess_wide_send(wired_sendsess* s, u64 pn, usz n) {
  wired_sendq_slice sl;
  for (usz i = 0; i < n; i++) {
    CHECK(wired_sendsess_take(s, &sl) == 1);
    CHECK(wired_sendsess_sent(s, &sl, pn + i, 0) == 1);
  }
}

/* A borrowed log holds WIRED_SENDSESS_WIDE slices, not one more. All of them
 * can be lost at once, are reported and fit its requeue, and go out again. */
static void test_sendsess_widen(void) {
  static u8                        bytes[(WIRED_SENDSESS_WIDE + 1) * 10];
  static wired_sendsess_wide       w;
  static wired_sendsess_lost_slice lost[SENDSESS_LOG_MAX];
  wired_sendsess                   s;
  wired_sendq_slice                sl;
  const u64                        n = WIRED_SENDSESS_WIDE;
  bytes_memset(&w, 0xff, sizeof w); /* what the last borrower left */
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  wired_sendsess_widen(&s, &w);
  sendsess_wide_send(&s, 0, n);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, n, 0) == 0);
  CHECK(wired_sendsess_inflight(&s) == n);
  wired_sendsess_untake(&s, &sl);
  CHECK(
      wired_sendsess_detect_lost(&s, n + 9, 0, 0, lost, SENDSESS_LOG_MAX) == n);
  CHECK(s.requeue_n == n + 1 && wired_sendsess_inflight(&s) == 0);
  CHECK(lost[n - 1].pn == n - 1 && lost[n - 1].offset == (n - 1) * 10);
  sendsess_wide_send(&s, n + 10, n);
  wired_sendsess_ack(&s, 0, 3 * n);
  sendsess_wide_send(&s, 3 * n, 1);
  CHECK(wired_sendsess_done(&s) == 0);
  wired_sendsess_ack(&s, 3 * n, 3 * n);
  CHECK(wired_sendsess_done(&s) == 1);
}

/* Armed again, a session has its own log back: the borrowed one may belong to
 * another stream by then. */
static void test_sendsess_widen_ends_with_arm(void) {
  static u8                  bytes[(WIRED_SENDSESS_LOG + 1) * 10];
  static wired_sendsess_wide w;
  wired_sendsess             s;
  wired_sendq_slice          sl;
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  wired_sendsess_widen(&s, &w);
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  sendsess_wide_send(&s, 7, WIRED_SENDSESS_LOG);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 1000, 0) == 0);
  CHECK(w.log[0].inflight == 0);
}

/* Past the log's old 32-slice cap, in-flight bytes must keep accumulating
 * instead of silently losing track of newly sent slices. 35 slices * 10
 * bytes = 350, comfortably past the old 32-entry ceiling. */
static void test_sendsess_inflight_bytes_survive_past_old_cap(void) {
  u8                bytes[350];
  wired_sendsess    s;
  wired_sendq_slice sl;
  usz               i;
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  for (i = 0; i < 35; i++) {
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, i, 0) == 1);
  }
  CHECK(wired_sendsess_inflight_bytes(&s) == 350);
}

/* A slice taken from the sendq whose send then failed must be offered
 * again by the next take. Without this, the cursor's advance at take time
 * makes a failed send a permanent hole: the bytes count as consumed for
 * flow control yet were never logged in flight, so loss detection and PTO
 * never resend them and the peer waits on the gap forever. */
static void test_sendsess_untake_reoffers_sendq_slice(void) {
  u8                bytes[30];
  wired_sendsess    s;
  wired_sendq_slice a, b;
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  CHECK(wired_sendsess_take(&s, &a) == 1);
  wired_sendsess_untake(&s, &a);
  CHECK(wired_sendsess_take(&s, &b) == 1);
  CHECK(b.offset == a.offset && b.len == a.len);
}

/* Same contract for a slice that came off the requeue (a loss/PTO
 * retransmit whose re-send failed): the slot it was popped from is free by
 * definition, so it goes straight back and is offered again. */
static void test_sendsess_untake_reoffers_requeued_slice(void) {
  u8                bytes[30];
  wired_sendsess    s;
  wired_sendq_slice a, b;
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  wired_sendsess_take(&s, &a);
  wired_sendsess_sent(&s, &a, 1, 0);
  wired_sendsess_pto_fire(&s, 0, 3); /* requeues the one in-flight slice */
  CHECK(wired_sendsess_take(&s, &a) == 1); /* off the requeue */
  wired_sendsess_untake(&s, &a);
  CHECK(wired_sendsess_take(&s, &b) == 1);
  CHECK(b.offset == a.offset && b.len == a.len);
}

/* reclaim_base: bytes below the lowest in-flight or requeued offset are
 * reclaimable; nothing pending -> the whole taken prefix (q.cur) is.
 * ring_room = cap - (queued end - reclaim_base). */
static void test_sendsess_reclaim_base_and_ring_room(void) {
  u8                buf[100];
  wired_sendsess    s;
  wired_sendq_slice a, b, c;
  wired_sendsess_arm(&s, buf, 60, 20);
  CHECK(wired_sendsess_reclaim_base(&s) == 0);
  CHECK(wired_sendsess_ring_room(&s, 100) == 40); /* live span = 60 queued */
  CHECK(wired_sendsess_take(&s, &a) == 1);        /* [0,20) */
  CHECK(wired_sendsess_take(&s, &b) == 1);        /* [20,40) */
  CHECK(wired_sendsess_sent(&s, &a, 1, 0) == 1);
  CHECK(wired_sendsess_sent(&s, &b, 2, 0) == 1);
  CHECK(wired_sendsess_reclaim_base(&s) == 0); /* pn 1 still in flight */
  wired_sendsess_ack(&s, 1, 1);
  CHECK(wired_sendsess_reclaim_base(&s) == 20); /* pn 2 pins the base */
  wired_sendsess_ack(&s, 2, 2);
  CHECK(wired_sendsess_reclaim_base(&s) == 40); /* q.cur: unsent tail live */
  CHECK(wired_sendsess_ring_room(&s, 100) == 80);
  CHECK(wired_sendsess_take(&s, &c) == 1); /* [40,60) */
  CHECK(wired_sendsess_sent(&s, &c, 3, 0) == 1);
  CHECK(wired_sendsess_pto_fire(&s, 0, 5) == 1); /* moves [40,60) to requeue */
  CHECK(wired_sendsess_reclaim_base(&s) == 40);  /* requeued slice pins it */
}

/* RFC 9000 13.3: a slice requeued as lost whose packet is then
 * acknowledged is dropped, not resent; a requeued slice whose packet stays
 * unacknowledged keeps its place, and an untaken slice keeps its pn. */
static void test_sendsess_requeue_dropped_on_late_ack(void) {
  u8                bytes[30];
  wired_sendsess    s;
  wired_sendq_slice sl;
  wired_sendsess_arm(&s, bytes, 30, 10);
  for (u64 pn = 0; pn < 3; pn++) {
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, pn, 0) == 1);
  }
  wired_sendsess_ack(&s, 2, 2);
  CHECK(wired_sendsess_detect_lost(&s, 2, 10, 1000, 0, 0) == 2);
  CHECK(s.requeue_n == 2);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  wired_sendsess_untake(&s, &sl); /* the taken slice keeps its lost pn */
  wired_sendsess_ack_requeued(&s, 0, 0);
  CHECK(s.requeue_n == 1);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(sl.offset == 10); /* pn 1's slice, the one still unacknowledged */
  CHECK(wired_sendsess_take(&s, &sl) == 0); /* pn 0's slice is not resent */
}

/* RFC 9000 4.5: nothing is sent at or beyond the final size -- the last
 * slice ends exactly at it with FIN, no further slice is offered, and a
 * lost slice comes back at its own offset, still inside it. */
static void test_sendsess_never_past_final_size(void) {
  u8                bytes[25];
  wired_sendsess    s;
  wired_sendq_slice sl, lost;
  usz               end = 0;
  int               fin = 0;
  wired_sendsess_arm(&s, bytes, 25, 10);
  CHECK(wired_sendsess_take(&s, &lost) == 1);
  while (wired_sendsess_take(&s, &sl)) {
    CHECK(sl.offset + sl.len <= 25);
    end = sl.offset + sl.len;
    fin = sl.fin;
  }
  CHECK(end == 25 && fin == 1);
  s.requeue[s.requeue_n++] = lost;
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(sl.offset == 0 && sl.len == 10);
  CHECK(wired_sendsess_take(&s, &sl) == 0);
}

/* Reference full-log scans the running totals must always equal. */
static usz sendsess_scan_n(const wired_sendsess* s) {
  usz n = 0;
  for (usz i = 0; i < WIRED_SENDSESS_LOG; i++) {
    n += (usz)(s->log[i].inflight != 0);
  }
  return n;
}

static usz sendsess_scan_len(const wired_sendsess* s) {
  usz n = 0;
  for (usz i = 0; i < WIRED_SENDSESS_LOG; i++) {
    n += s->log[i].inflight ? s->log[i].sl.len : 0;
  }
  return n;
}

static int sendsess_totals_match(const wired_sendsess* s) {
  return wired_sendsess_inflight(s) == sendsess_scan_n(s) &&
         wired_sendsess_inflight_bytes(s) == sendsess_scan_len(s);
}

/* The O(1) in-flight count/bytes track every transition a full scan of the
 * log sees: send, ACK, loss requeue, slot reuse below the high-water mark
 * (an entry left above a reused slot still acks and is still declared
 * lost), and re-arm. */
static void test_sendsess_inflight_totals_track_log(void) {
  u8                        bytes[100];
  wired_sendsess            s = {0};
  wired_sendq_slice         sl;
  wired_sendsess_lost_slice lost[8];
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  CHECK(sendsess_totals_match(&s) && wired_sendsess_inflight(&s) == 0);
  for (u64 pn = 0; pn < 6; pn++) { /* slots 0..5 */
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, pn, 0) == 1);
  }
  CHECK(sendsess_totals_match(&s) && wired_sendsess_inflight_bytes(&s) == 60);
  wired_sendsess_ack(&s, 0, 1); /* frees slots 0,1 */
  CHECK(sendsess_totals_match(&s) && wired_sendsess_inflight(&s) == 4);
  CHECK(wired_sendsess_take(&s, &sl) == 1);
  CHECK(wired_sendsess_sent(&s, &sl, 9, 0) == 1); /* reuses slot 0 */
  CHECK(s.log[0].inflight && s.log[0].pn == 9);
  CHECK(sendsess_totals_match(&s) && wired_sendsess_inflight(&s) == 5);
  wired_sendsess_ack(&s, 5, 5); /* the top slot, above the reused one */
  CHECK(sendsess_totals_match(&s) && !s.log[5].inflight);
  wired_sendsess_ack(&s, 9, 9); /* largest 9: pns 2,3,4 are lost */
  CHECK(wired_sendsess_detect_lost(&s, 9, 0, 0, lost, 8) == 3);
  CHECK(sendsess_totals_match(&s) && wired_sendsess_inflight(&s) == 0);
  wired_sendsess_arm(&s, bytes, sizeof bytes, 10);
  CHECK(sendsess_totals_match(&s) && wired_sendsess_inflight_bytes(&s) == 0);
}

/* RFC 9002 6.1: a loss found while the requeue is full is reported but the
 * slice stays in flight (not dropped), so the next detect pass requeues it
 * once room frees up. */
static void test_sendsess_lost_with_requeue_full_stays_inflight(void) {
  u8                        bytes[50];
  wired_sendsess            s;
  wired_sendq_slice         sl;
  wired_sendsess_lost_slice lost[4] = {0};
  wired_sendsess_arm(&s, bytes, 50, 10);
  for (u64 pn = 0; pn < 4; pn++) {
    CHECK(wired_sendsess_take(&s, &sl) == 1);
    CHECK(wired_sendsess_sent(&s, &sl, pn, 0) == 1);
  }
  wired_sendsess_ack(&s, 3, 3);
  s.requeue_n = SENDSESS_REQUEUE_CAP;
  CHECK(wired_sendsess_detect_lost(&s, 3, 0, 0, lost, 4) == 1);
  CHECK(s.requeue_n == SENDSESS_REQUEUE_CAP);
  CHECK(wired_sendsess_inflight(&s) == 3); /* pn 0 still in flight */
  s.requeue_n = 0;
  CHECK(wired_sendsess_detect_lost(&s, 3, 0, 0, lost, 4) == 1);
  CHECK(s.requeue_n == 1 && s.requeue[0].offset == 0);
}

#if WIRED_PATH_SLOTS > 1
/* Take the next slice and record it as packet pn of slot. */
static wired_sendq_slice ssmp_send(wired_sendsess* s, int slot, u64 pn) {
  wired_sendq_slice sl = {0};
  CHECK(wired_sendsess_take(s, &sl) == 1);
  CHECK(wired_sendsess_sent(s, &sl, pnkey_of(slot, pn), pn) == 1);
  return sl;
}

/* RFC 10069 2.4: number 5 is a different packet on every path. */
static void test_sendsess_mp_ack(void) {
  u8             bytes[20];
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 20, 10);
  ssmp_send(&s, 0, 5);
  ssmp_send(&s, 1, 5);
  wired_sendsess_ack(&s, pnkey_of(1, 5), pnkey_of(1, 5));
  CHECK(wired_sendsess_inflight(&s) == 1);
  CHECK(s.log[0].inflight == 1 && s.log[0].pn == 5);
  CHECK(wired_sendsess_inflight_slot(&s, 1) == 0);
  CHECK(wired_sendsess_on_slot(&s, 0) == 1);
  CHECK(wired_sendsess_on_slot(&s, 1) == 0); /* its entry keeps the key */
}

/* An ACK on one path says nothing about packets sent on another, by the
 * packet threshold or by time. */
static void test_sendsess_mp_detect(void) {
  u8             bytes[30];
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 30, 10);
  ssmp_send(&s, 0, 5);
  ssmp_send(&s, 1, 5);
  ssmp_send(&s, 1, 100);
  wired_sendsess_ack(&s, pnkey_of(1, 100), pnkey_of(1, 100));
  CHECK(
      wired_sendsess_detect_lost(&s, pnkey_of(1, 100), 9999, 1000, 0, 0) == 1);
  CHECK(s.requeue_n == 1 && s.requeue_pn[0] == pnkey_of(1, 5) + 1);
  CHECK(s.log[0].inflight == 1);
  /* the other way round: slot 1's keys are above every number of slot 0 */
  CHECK(wired_sendsess_detect_lost(&s, 100, 9999, 1000, 0, 0) == 1);
  CHECK(wired_sendsess_inflight(&s) == 0);
}

/* A slot about to be reused: its slices are resent, and an ACK of the new
 * path's packet with the same number does not drop them. */
static void test_sendsess_mp_forget(void) {
  u8             bytes[40];
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 40, 10);
  ssmp_send(&s, 0, 5);
  ssmp_send(&s, 1, 5);
  ssmp_send(&s, 1, 6);
  wired_sendsess_detect_lost(&s, pnkey_of(1, 9), 0, 0, 0, 0);
  CHECK(s.requeue_n == 2);
  ssmp_send(&s, 1, 10); /* one of the two resent, one still queued */
  CHECK(wired_sendsess_forget(&s, 1) == 2);
  CHECK(s.requeue_n == 2 && s.lost_n == 0);
  CHECK(s.log[0].inflight == 1 && s.log[0].pn == 5);
  CHECK(wired_sendsess_inflight_slot(&s, 0) == 10);
  CHECK(wired_sendsess_inflight_slot(&s, 1) == 0);
  wired_sendsess_ack_requeued(&s, pnkey_of(1, 0), pnkey_of(1, 200));
  wired_sendsess_ack(&s, pnkey_of(1, 0), pnkey_of(1, 200));
  CHECK(s.requeue_n == 2 && wired_sendsess_inflight(&s) == 1);
  CHECK(wired_sendsess_forget(&s, 1) == 0);
}

/* A slot no longer used but not reused yet: a late ACK still counts. */
static void test_sendsess_mp_requeue(void) {
  u8             bytes[30];
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 30, 10);
  ssmp_send(&s, 0, 5);
  ssmp_send(&s, 1, 5);
  ssmp_send(&s, 1, 6);
  CHECK(wired_sendsess_requeue_slot(&s, 1, 0, 0) == 2);
  CHECK(wired_sendsess_inflight_slot(&s, 1) == 0);
  CHECK(wired_sendsess_inflight(&s) == 1);
  wired_sendsess_ack_requeued(&s, 5, 5); /* slot 0's packet 5 */
  CHECK(s.requeue_n == 2);
  wired_sendsess_ack_requeued(&s, pnkey_of(1, 5), pnkey_of(1, 5));
  CHECK(s.requeue_n == 1 && s.requeue[0].offset == 20);
}

/* What does not fit the requeue stays in flight until the next call. */
static void test_sendsess_mp_requeue_full(void) {
  u8             bytes[20];
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 20, 10);
  ssmp_send(&s, 1, 0);
  ssmp_send(&s, 1, 1);
  while (s.requeue_n < SENDSESS_REQUEUE_CAP - 1) {
    CHECK(sendsess_push(&s, &(wired_sendq_slice){500, 1, 0}, 0) == 1);
  }
  CHECK(wired_sendsess_requeue_slot(&s, 1, 0, 0) == 1);
  CHECK(wired_sendsess_inflight_slot(&s, 1) == 10);
  CHECK(wired_sendsess_requeue_slot(&s, 1, 0, 0) == 0);
  s.requeue_n = 0;
  CHECK(wired_sendsess_requeue_slot(&s, 1, 0, 0) == 1);
  CHECK(wired_sendsess_inflight_slot(&s, 1) == 0);
}

/* A copy queued for a probe (RFC 9002 6.2.4) is the resend of its slice. */
static void test_sendsess_mp_requeue_once(void) {
  u8                        bytes[30];
  wired_sendsess            s;
  wired_sendsess_lost_slice moved[4];
  wired_sendsess_arm(&s, bytes, 30, 10);
  ssmp_send(&s, 1, 0);
  ssmp_send(&s, 1, 1);
  ssmp_send(&s, 1, 2);
  CHECK(wired_sendsess_pto_probe(&s, 1) == 1);
  ssmp_send(&s, 1, 3); /* one copy sent, one still queued */
  CHECK(s.requeue_n == 1 && wired_sendsess_inflight(&s) == 4);
  CHECK(wired_sendsess_requeue_slot(&s, 1, moved, 4) == 4);
  CHECK(s.requeue_n == 3 && wired_sendsess_inflight(&s) == 0);
  for (usz i = 0; i < 4; i++) {
    CHECK(moved[i].pn == pnkey_of(1, i) && moved[i].length == 10);
  }
}

/* The same with the copy in flight on the other path. */
static void test_sendsess_mp_requeue_other(void) {
  u8             bytes[10];
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 10, 10);
  ssmp_send(&s, 1, 0);
  CHECK(wired_sendsess_pto_probe(&s, 1) == 1);
  ssmp_send(&s, 0, 0);
  CHECK(wired_sendsess_requeue_slot(&s, 1, 0, 0) == 1);
  CHECK(s.requeue_n == 0 && wired_sendsess_inflight(&s) == 1);
  CHECK(wired_sendsess_inflight_slot(&s, 0) == 10);
}

static int ssmp_bytes_are(const wired_sendsess* s, usz a, usz b) {
  return wired_sendsess_inflight_slot(s, 0) == a &&
         wired_sendsess_inflight_slot(s, 1) == b &&
         wired_sendsess_inflight_bytes(s) == a + b;
}

/* RFC 10069 1: each path has its own congestion window. */
static void test_sendsess_mp_inflight(void) {
  u8             bytes[2300];
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 2300, 1000);
  ssmp_send(&s, 0, 0);
  s.q.chunk = 300;
  ssmp_send(&s, 1, 0);
  CHECK(ssmp_bytes_are(&s, 1000, 300));
  ssmp_send(&s, 1, 1);
  wired_sendsess_ack(&s, pnkey_of(1, 1), pnkey_of(1, 1));
  CHECK(ssmp_bytes_are(&s, 1000, 300));
  CHECK(wired_sendsess_detect_lost(&s, pnkey_of(1, 9), 0, 0, 0, 0) == 1);
  CHECK(ssmp_bytes_are(&s, 1000, 0));
  wired_sendsess_arm(&s, bytes, 2300, 1000);
  CHECK(ssmp_bytes_are(&s, 0, 0));
}

/* RFC 9002 6.2.4: slot 1's timer probes with slot 1's oldest data. */
static void test_sendsess_mp_probe(void) {
  u8             bytes[60];
  u64            t = 0;
  wired_sendsess s;
  wired_sendsess_arm(&s, bytes, 60, 10);
  ssmp_send(&s, 0, 0);
  ssmp_send(&s, 0, 1);
  ssmp_send(&s, 1, 7);
  ssmp_send(&s, 1, 8);
  ssmp_send(&s, 1, 9);
  CHECK(wired_sendsess_oldest_sent_ms(&s, 1, &t) == 1 && t == 7);
  CHECK(wired_sendsess_pto_probe(&s, 1) == 1);
  CHECK(s.requeue_n == 2);
  CHECK(s.requeue[0].offset == 20 && s.requeue[1].offset == 30);
  CHECK(wired_sendsess_inflight(&s) == 5);
  s.requeue_n = 0;
  CHECK(wired_sendsess_pto_probe(&s, 2) == 0 && s.requeue_n == 0);
}

/* A log of LOG lost slices of len bytes beside a requeue filled with 1-byte
 * slices: the worst wired_sendsess_forget can leave. */
static void ssmp_both_full(wired_sendsess* s, const u8* bytes, usz len) {
  wired_sendsess_arm(s, bytes, WIRED_SENDSESS_LOG * len, len);
  for (u64 i = 0; i < WIRED_SENDSESS_LOG; i++) {
    ssmp_send(s, 1, i);
  }
  for (usz i = 0; i < SENDSESS_REQUEUE_CAP; i++) {
    s->requeue[i]    = (wired_sendq_slice){i, 1, 0};
    s->requeue_pn[i] = 0;
  }
  s->requeue_n = SENDSESS_REQUEUE_CAP;
  CHECK(wired_sendsess_forget(s, 1) == WIRED_SENDSESS_LOG);
  CHECK(s->lost_n == WIRED_SENDSESS_LOG);
}

/* A lost slice whose send failed goes back to where it was. */
static void test_sendsess_mp_forget_untake(void) {
  static u8         bytes[WIRED_SENDSESS_LOG * 20];
  wired_sendsess    s;
  wired_sendq_slice a, b;
  ssmp_both_full(&s, bytes, 20);
  CHECK(wired_sendsess_take(&s, &a) == 1 && a.len == 20);
  CHECK(s.lost_n == WIRED_SENDSESS_LOG - 1);
  wired_sendsess_untake(&s, &a);
  CHECK(s.lost_n == WIRED_SENDSESS_LOG);
  CHECK(s.requeue_n == SENDSESS_REQUEUE_CAP);
  CHECK(wired_sendsess_inflight(&s) == WIRED_SENDSESS_LOG);
  CHECK(wired_sendsess_inflight_bytes(&s) == 0);
  CHECK(wired_sendsess_take(&s, &b) == 1);
  CHECK(b.offset == a.offset && b.len == 20);
  wired_sendsess_untake(&s, &b);
  /* the path's packets got smaller: no room for the rest of a split slice */
  s.q.chunk = 12;
  CHECK(wired_sendsess_lost_next(&s) < 0);
  CHECK(wired_sendsess_take(&s, &b) == 1 && b.len == 1); /* from the requeue */
  CHECK(wired_sendsess_lost_next(&s) == 0);
  CHECK(wired_sendsess_take(&s, &b) == 1);
  CHECK(b.offset == a.offset && b.len == 12);
  CHECK(s.requeue_n == SENDSESS_REQUEUE_CAP);
  CHECK(s.requeue[s.requeue_n - 1].offset == a.offset + 12);
  CHECK(s.requeue[s.requeue_n - 1].len == 8);
}
#endif

void test_sendsess(void) {
#if WIRED_PATH_SLOTS > 1
  test_sendsess_mp_ack();
  test_sendsess_mp_detect();
  test_sendsess_mp_forget();
  test_sendsess_mp_forget_untake();
  test_sendsess_mp_requeue();
  test_sendsess_mp_requeue_full();
  test_sendsess_mp_requeue_once();
  test_sendsess_mp_requeue_other();
  test_sendsess_mp_inflight();
  test_sendsess_mp_probe();
#endif
  test_sendsess_lost_with_requeue_full_stays_inflight();
  test_sendsess_inflight_totals_track_log();
  test_sendsess_never_past_final_size();
  test_sendsess_take_and_track();
  test_sendsess_ack_consumes();
  test_sendsess_done_only_after_all_acked();
  test_sendsess_extend_grows_live_session();
  test_sendsess_extend_after_drained_reactivates();
  test_sendsess_requeue_first();
  test_sendsess_threshold_declares_lost();
  test_sendsess_lost_slice_carries_sent_ms();
  test_sendsess_time_threshold_declares_lost_alone();
  test_sendsess_time_threshold_requires_later_ack();
  test_sendsess_packet_threshold_requires_later_ack();
  test_sendsess_time_threshold_skipped_without_rtt_sample();
  test_sendsess_oldest_sent_ms();
  test_sendsess_pto_probes_two_oldest();
  test_sendsess_pto_single_inflight_probes_one();
  test_sendsess_pto_requeue_full_drops_second();
  test_sendsess_pto_resets_on_ack();
  test_sendsess_pto_exhaustion_fails();
  test_sendsess_peek_ack_bytes();
  test_sendsess_stream_offset_defaults_to_zero();
  test_sendsess_stream_offset_after_base_set();
  test_sendsess_stream_offset_explicit_each_round();
  test_sendsess_log_full_rejects_one_more();
  test_sendsess_log_capacity_matches_constant();
  test_sendsess_inflight_bytes_survive_past_old_cap();
  test_sendsess_widen();
  test_sendsess_widen_ends_with_arm();
  test_sendsess_untake_reoffers_sendq_slice();
  test_sendsess_untake_reoffers_requeued_slice();
  test_sendsess_reclaim_base_and_ring_room();
  test_sendsess_requeue_dropped_on_late_ack();
}
