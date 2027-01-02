#include "app/sctp_bench.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* DATA out, SACK in, T3 and congestion control: RFC 9260 6.1, 6.2.1, 6.3,
 * 6.9, 7.2, 8.1. */

/* A full chunk on the wire: header and data. */
#define SCTPTT_FULL 1104

static sctpb_end sctptt_was;

static u32 sctptt_tsn(u32 i) { return sctpb_a.my_tsn + i; }

/* DATA chunk i of those sent, over all packets; n = 0 past the last. */
static wired_span sctptt_data_at(usz i, u8* fl) {
  for (usz p = 0; p < sctpb_a.nout; p++) {
    u8 t = 0;
    for (usz k = 0; t != 0xff; k++) {
      wired_span b = sctpb_at(p, k, &t);
      if (t == 0 && !i--) {
        *fl = b.p[-3];
        return b;
      }
    }
  }
  return wired_span_of(0, 0);
}

/* SACK to cum with up to two gap blocks (0 = none). */
static void sctptt_sack_gaps(u32 cum, u32 rwnd, u32 g1, u32 g2) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(3, 0);
  sctpb_u32(cum);
  sctpb_u32(rwnd);
  sctpb_u16((g1 != 0) + (g2 != 0));
  sctpb_u16(0);
  if (g1) {
    sctpb_u32(g1);
  }
  if (g2) {
    sctpb_u32(g2);
  }
  sctpb_feed();
}

static void sctptt_ack(u32 cum) { sctptt_sack_gaps(cum, 1 << 20, 0, 0); }

/* 9260-004/027/028/045/141/149/150/152: one chunk, or several with the
 * same SSN and PPID, in packets that fit. */
static void test_sctptt_fragments(void) {
  static const struct {
    usz n, chunks;
  } c[] = {{1, 1}, {1088, 1}, {1089, 2}, {2176, 2}, {2177, 3}};
  u8 fl;
  for (usz i = 0; i < 5; i++) {
    sctpb_up(0);
    CHECK(sctpb_send(7, c[i].n));
    CHECK(sctpb_count(0) == c[i].chunks);
    for (usz k = 0; k < c[i].chunks; k++) {
      wired_span d = sctptt_data_at(k, &fl);
      CHECK(sctpb_word(d, 0) == sctptt_tsn((u32)k));
      CHECK(sctpb_word(d, 4) == 0x00070000 && sctpb_word(d, 8) == 51);
      CHECK(fl == ((k == 0) * 2 | (k + 1 == c[i].chunks)));
    }
  }
  sctptt_ack(sctptt_tsn(2));
  sctpb_clear(&sctpb_a);
  {
    const sctp_sendopt un = {.sid = 7, .ppid = 51, .unordered = 1};
    CHECK(sctpb_send_opt(&un, 1100) && sctpb_send(7, 1));
  }
  (void)sctptt_data_at(0, &fl);
  CHECK(fl == 6);
  (void)sctptt_data_at(1, &fl);
  CHECK(fl == 5);
  CHECK(sctpb_word(sctptt_data_at(2, &fl), 4) == 0x00070001); /* SSN 1 */
}

/* 9260-059/072, 8841-006/007/008: what is refused. */
static void test_sctptt_refused(void) {
  sctpb_init(&sctpb_a, 0);
  CHECK(!sctpb_send(0, 1));
  sctpb_up(0);
  CHECK(!sctpb_send(0, 0) && !sctpb_send(0, SCTP_MSG_MAX + 1));
  CHECK(!sctpb_send(65535, 1) && sctpb_send(65534, 1));
  sctpb_a.s.cfg.max_msg = 100;
  CHECK(sctpb_send(0, 100) && !sctpb_send(0, 101));
  sctpb_a.s.cfg.max_msg = 1 << 30;
  CHECK(!sctpb_send(0, SCTP_MSG_MAX + 1));
  sctp_shutdown(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  CHECK(!sctpb_send(0, 1));
}

/* The store is full, by bytes and by chunks, until acknowledged. */
static void test_sctptt_store_full(void) {
  u32 n = 0;
  sctpb_up(0);
  CHECK(sctpb_send(0, SCTP_MSG_MAX) && sctpb_send(0, SCTP_MSG_MAX));
  CHECK(!sctpb_send(0, 1));
  sctpb_up(0);
  while (n <= SCTP_TX_CHUNKS && sctpb_send(0, 1)) {
    n++;
  }
  CHECK(n == SCTP_TX_CHUNKS);
  sctptt_ack(sctptt_tsn(0));
  CHECK(sctpb_send(0, 1) && !sctpb_send(0, 1));
}

/* 9260-107/109/154/159: 4344 bytes to begin with, passed by less than a
 * packet; never more than four packets at once. */
static void test_sctptt_initial_window(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 40000));
  CHECK(sctpb_a.nout == 4 && sctpb_a.s.flight == 4 * SCTPTT_FULL);
  sctpb_a.s.cwnd = 1 << 20;
  sctpb_clear(&sctpb_a);
  sctptt_ack(sctptt_tsn(0));
  CHECK(sctpb_a.nout == 4);
}

/* 9260-156/157/158: slow start, then one PMDCS per window, only while the
 * window is used. */
static void test_sctptt_window_growth(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 60000));
  sctptt_ack(sctptt_tsn(1)); /* 2208 bytes: capped at one PMDCS */
  CHECK(sctpb_a.s.cwnd == 4344 + 1120);
  sctptt_ack(sctptt_tsn(2)); /* one chunk */
  CHECK(sctpb_a.s.cwnd == 4344 + 1120 + SCTPTT_FULL);
  sctpb_up(0);
  CHECK(sctpb_send(0, 1000));
  sctptt_ack(sctptt_tsn(0)); /* the window was not full */
  CHECK(sctpb_a.s.cwnd == 4344);
  sctpb_up(0);
  CHECK(sctpb_send(0, 60000));
  sctpb_a.s.ssthresh = 4000;
  sctptt_ack(sctptt_tsn(2)); /* 3312 of 4344 */
  CHECK(sctpb_a.s.cwnd == 4344 && sctpb_a.s.pba == 3312);
  sctptt_ack(sctptt_tsn(3));
  CHECK(sctpb_a.s.cwnd == 4344 + 1120);
  CHECK(sctpb_a.s.pba == 3312 + SCTPTT_FULL - 4344);
}

/* 9260-130 to 133/135: RFC 9260 6.3.1 worked by hand for 2000 ms, then
 * 1000 ms. */
static void test_sctptt_rto(void) {
  sctpb_up(0);
  CHECK(sctpb_a.s.rto == 1000);
  sctpb_a.s.rto = 20000; /* keep T3 out of it */
  CHECK(sctpb_send(0, 10));
  sctpb_a.now += 2000;
  sctptt_ack(sctptt_tsn(0));
  CHECK(sctpb_a.s.srtt8 == 16000 && sctpb_a.s.rttvar4 == 4000);
  CHECK(sctpb_a.s.rto == 6000);
  CHECK(sctpb_send(0, 10));
  sctpb_a.now += 1000;
  sctptt_ack(sctptt_tsn(1));
  /* RTTVAR = 750 + 250, SRTT = 1750 + 125 */
  CHECK(sctpb_a.s.rttvar4 == 4000 && sctpb_a.s.srtt8 == 15000);
  CHECK(sctpb_a.s.rto == 5875);
  sctpb_up(0);
  CHECK(sctpb_send(0, 10));
  sctpb_a.now += 1;
  sctptt_ack(sctptt_tsn(0));
  CHECK(sctpb_a.s.rto == 1000 && sctpb_a.s.rttvar4 >= 4);
}

/* 9260-108/111/134/138/139/162: T3 halves nothing it should not, sends
 * one packet, and one only until something is acknowledged. */
static void test_sctptt_timeout(void) {
  u8 fl;
  sctpb_up(0);
  sctpb_a.s.cwnd = 20000;
  CHECK(sctpb_send(0, 20000));
  sctpb_tick(100); /* four packets at a time */
  CHECK(sctpb_a.s.flight > 20000);
  sctpb_clear(&sctpb_a);
  sctpb_tick(890);
  CHECK(sctpb_a.nout == 0);
  sctpb_tick(10);
  CHECK(sctpb_a.nout == 1);
  CHECK(sctpb_word(sctptt_data_at(0, &fl), 0) == sctptt_tsn(0));
  CHECK(sctpb_a.s.cwnd == 1120 && sctpb_a.s.ssthresh == 10000);
  CHECK(sctpb_a.s.rto == 2000);
  sctpb_tick(1990);
  CHECK(sctpb_a.nout == 1);
  sctpb_tick(10);
  CHECK(sctpb_a.nout == 2 && sctpb_a.s.ssthresh == 4480);
  sctpb_clear(&sctpb_a);
  sctptt_ack(sctptt_tsn(0));
  CHECK(sctpb_a.s.srtt8 == 0); /* Karn */
  CHECK(sctpb_word(sctptt_data_at(0, &fl), 0) == sctptt_tsn(1));
  CHECK(sctpb_a.nout >= 1 && sctpb_a.nout <= 2);
}

/* 9260-136/137. */
static void test_sctptt_timer_follows_acks(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 2000));
  sctpb_tick(500);
  sctptt_ack(sctptt_tsn(0));
  CHECK(sctpb_a.s.tm[SCTP_T3] == sctpb_a.now + sctpb_a.s.rto);
  sctptt_ack(sctptt_tsn(1));
  CHECK(sctpb_a.s.tm[SCTP_T3] == 0);
}

/* RFC 9260 6.3.1, 6.3.2: a deadline set while the RTO was backed off does
 * not outlive that, when another chunk gives a new measurement. */
static void test_sctptt_timer_follows_rto(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 10));
  sctpb_tick(1000 + 2000);
  CHECK(sctpb_a.s.tm[SCTP_T3] == sctpb_a.now + 4000);
  sctpb_a.s.after_to = 0;
  CHECK(sctpb_send(0, 10));
  sctpb_tick(100);
  sctptt_sack_gaps(sctptt_tsn(0) - 1, 1 << 20, 0x00020002, 0);
  CHECK(sctpb_a.s.rto == 1000);
  CHECK(sctpb_a.s.tm[SCTP_T3] == sctpb_a.now + 1000);
}

/* 9260-169/183: ten retransmissions, then the end. */
static void test_sctptt_gives_up(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 10));
  for (u32 i = 0; i < 11; i++) {
    CHECK(sctpb_a.nout == i + 1 && !sctpb_a.downs);
    sctpb_a.now = sctpb_a.s.tm[SCTP_T3];
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  }
  CHECK(sctpb_a.nout == 11 && sctpb_a.downs == 1);
  CHECK(sctpb_a.why == SCTP_DOWN_TIMEOUT);
}

/* The highest TSN in what A sent since sctpb_clear. */
static u32 sctptt_highest(void) {
  u32 top = sctptt_tsn(0);
  u8  fl;
  for (usz i = 0; i < sctpb_count(0); i++) {
    u32 tsn = sctpb_word(sctptt_data_at(i, &fl), 0);
    top     = sctp_tsn_lt(top, tsn) ? tsn : top;
  }
  return top;
}

/* 9260-161/163 to 167: three reports, one packet at once, one reduction
 * per window; never a second fast retransmission. */
static void test_sctptt_fast_retransmit(void) {
  u8  fl;
  u32 cwnd, last;
  sctpb_up(0);
  sctpb_a.s.cwnd = 12000;
  CHECK(sctpb_send(0, 30000)); /* chunks 0 .. 3 */
  sctptt_sack_gaps(sctptt_tsn(0) - 1, 1 << 20, 0x00020002, 0);
  sctptt_sack_gaps(sctptt_tsn(0) - 1, 1 << 20, 0x00020003, 0);
  cwnd = sctpb_a.s.cwnd;
  last = sctptt_highest();
  sctpb_clear(&sctpb_a);
  sctptt_sack_gaps(sctptt_tsn(0) - 1, 1 << 20, 0x00020004, 0);
  CHECK(sctpb_word(sctptt_data_at(0, &fl), 0) == sctptt_tsn(0));
  CHECK(sctpb_a.s.cwnd == cwnd / 2 && sctpb_a.s.ssthresh == cwnd / 2);
  CHECK(sctpb_a.s.recovery == 1);
  sctpb_clear(&sctpb_a);
  for (u32 i = 5; i < 9; i++) { /* still missing: no second time */
    sctptt_sack_gaps(sctptt_tsn(0) - 1, 1 << 20, 0x00020000 | i, 0);
  }
  for (usz i = 0; i < sctpb_count(0); i++) {
    CHECK(sctpb_word(sctptt_data_at(i, &fl), 0) != sctptt_tsn(0));
  }
  CHECK(sctpb_a.s.cwnd == cwnd / 2);
  CHECK(last != sctptt_tsn(0) && sctp_tsn_lt(last, sctpb_a.s.tx_tsn));
  sctptt_ack(last - 1); /* what was sent before it began: all but one */
  CHECK(sctpb_a.s.recovery == 1);
  sctptt_ack(last);
  CHECK(sctpb_a.s.recovery == 0);
}

/* 9260-163: a SACK that acknowledges nothing new past the hole reports
 * nothing. */
static void test_sctptt_repeated_sack(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 4000));
  sctpb_clear(&sctpb_a);
  for (u32 i = 0; i < 9; i++) {
    sctptt_sack_gaps(sctptt_tsn(0) - 1, 1 << 20, 0x00020002, 0);
  }
  CHECK(sctpb_count(0) == 0);
}

/* 9260-127: what a gap block acknowledged is outstanding again. */
static void test_sctptt_reneged(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 3000));
  sctptt_sack_gaps(sctptt_tsn(0), 1 << 20, 0x00020002, 0);
  CHECK(sctpb_a.s.flight == SCTPTT_FULL);
  sctptt_sack_gaps(sctptt_tsn(0), 1 << 20, 0, 0);
  CHECK(sctpb_a.s.flight > SCTPTT_FULL && sctpb_a.s.tm[SCTP_T3]);
  sctptt_ack(sctptt_tsn(2));
  CHECK(sctpb_a.s.flight == 0 && sctpb_a.s.tx_una == sctpb_a.s.tx_end);
}

/* L-webrtc-0027: a SACK walks over all that is in flight, so a packet has
 * one that counts. The second here would take back what the first says. */
static void test_sctptt_one_sack_a_packet(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 3000));
  sctpb_pkt(sctpb_a.my_tag);
  for (u32 gaps = 1; gaps < 2; gaps--) {
    sctpb_chunk(3, 0);
    sctpb_u32(sctptt_tsn(0));
    sctpb_u32(1 << 20);
    sctpb_u16(gaps);
    sctpb_u16(0);
    if (gaps) {
      sctpb_u32(0x00020002);
    }
  }
  sctpb_feed();
  CHECK(sctpb_a.s.flight == SCTPTT_FULL);
  sctptt_sack_gaps(sctptt_tsn(0), 1 << 20, 0, 0); /* in the next it does */
  CHECK(sctpb_a.s.flight > SCTPTT_FULL);
}

/* RFC 9260 8.1: a chunk acknowledged, taken back and acknowledged again is
 * no sign of progress: the errors add up all the same. */
static void test_sctptt_reneged_for_ever(void) {
  u32 n = 0;
  sctpb_up(0);
  CHECK(sctpb_send(0, 3000));
  for (; n < 100000 && !sctpb_a.downs; n++) {
    sctptt_sack_gaps(sctptt_tsn(0), 1 << 20, n % 2 ? 0 : 0x00020002, 0);
    sctpb_clear(&sctpb_a);
    sctpb_tick(100);
  }
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_TIMEOUT);
}

/* 9260-125: an older SACK. */
static void test_sctptt_old_sack(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 3000));
  sctptt_ack(sctptt_tsn(1));
  sctptt_was = sctpb_a;
  sctptt_sack_gaps(sctptt_tsn(0), 5, 0x00020002, 0);
  CHECK(sctpb_same(&sctpb_a, &sctptt_was));
}

/* 9260-129, GHSA-7r5c-56f3-85c6: TSNs never sent, by the cumulative value
 * (the very first SACK too) and by a gap block up to 65535. */
static void test_sctptt_unsent_acked(void) {
  static const struct {
    u32 cum, gap;
  } c[] = {
      {0, 0},
      {1, 0},
      {0x7ffffffe, 0},
      {(u32)-1, 0x00020002},
      {(u32)-1, 0x0001ffff}};
  for (usz i = 0; i < 5; i++) {
    sctpb_up(0);
    sctptt_sack_gaps(sctptt_tsn(c[i].cum), 1 << 20, c[i].gap, 0);
    CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_ERROR);
    CHECK(be_get_be16(sctpb_sent(6).p) == 13);
  }
}

/* CVE-2026-123805: counts past the chunk, and blocks that are not in
 * order (backwards, overlapping, zero). */
static void test_sctptt_malformed_sack(void) {
  static const u32 bad[][2] = {
      {0x00030002, 0},
      {0x00020003, 0x00030004},
      {0x00000001, 0},
      {0x00030003, 0x00020002}};
  sctpb_up(0);
  CHECK(sctpb_send(0, 4000));
  sctptt_was = sctpb_a;
  for (u32 i = 0; i < 4; i++) {
    sctptt_sack_gaps(sctptt_tsn(0) - 1, 5, bad[i][0], bad[i][1]);
  }
  for (u32 i = 0; i < 4; i++) {
    static const u16 n[4][2] = {{1, 0}, {0, 1}, {0xffff, 0xffff}, {0x4000, 0}};
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_chunk(3, 0);
    sctpb_u32(sctptt_tsn(0));
    sctpb_u32(5);
    sctpb_u16(n[i][0]);
    sctpb_u16(n[i][1]);
    sctpb_feed();
  }
  CHECK(sctpb_same(&sctpb_a, &sctptt_was));
}

/* 9260-103 to 106/126: a shut window gets one chunk per RTO, backed off,
 * and its answers keep the association up. */
static void test_sctptt_zero_window(void) {
  sctpb_up_ext(0, 1, 1500, SCTPB_PEER_TSN);
  CHECK(sctpb_send(0, 5000));
  CHECK(sctpb_a.nout == 1); /* the next whole chunk does not fit */
  sctpb_clear(&sctpb_a);
  sctptt_sack_gaps(sctptt_tsn(0), 0, 0, 0);
  CHECK(sctpb_a.nout == 0);
  sctpb_tick(990);
  CHECK(sctpb_a.nout == 0);
  sctpb_tick(10);
  CHECK(sctpb_a.nout == 1);
  for (u32 i = 0; i < 20; i++) { /* dropped there, but answered */
    sctptt_sack_gaps(sctptt_tsn(0), 0, 0, 0);
    sctpb_tick(60000);
  }
  CHECK(sctpb_a.downs == 0 && sctpb_a.nout <= 24);
  sctpb_clear(&sctpb_a);
  sctptt_sack_gaps(sctptt_tsn(0), 100000, 0, 0);
  sctpb_tick(60000);
  CHECK(sctpb_count(0) > 0);
  sctptt_ack(sctptt_tsn(1));
  CHECK(sctpb_a.s.tx_nxt >= 3);
}

/* 9260-160: an idle window halves per RTO, to 4 PMDCS. */
static void test_sctptt_idle_window(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 10));
  sctptt_ack(sctptt_tsn(0));
  sctpb_a.s.cwnd = 40000;
  sctpb_a.now += 2000;
  CHECK(sctpb_send(0, 10));
  CHECK(sctpb_a.s.cwnd == 10000 && sctpb_a.s.ssthresh == 40000);
  sctptt_ack(sctptt_tsn(1));
  sctpb_a.now += 1000000;
  CHECK(sctpb_send(0, 10) && sctpb_a.s.cwnd == 4480);
}

/* RFC 9260 7.2.1: the same seen by a timer that runs every 10 ms: one step
 * per RTO, and ssthresh stays what the window was before the first. */
static void test_sctptt_idle_ticks(void) {
  static const u32 want[] = {40000, 20000, 10000, 5000, 4480, 4480};
  sctpb_up(0);
  CHECK(sctpb_send(0, 10));
  sctptt_ack(sctptt_tsn(0));
  sctpb_a.s.cwnd = 40000;
  sctpb_tick(990);
  for (usz i = 0; i < 6; i++) {
    CHECK(sctpb_a.s.cwnd == want[i]);
    CHECK(sctpb_a.s.ssthresh == (i ? 40000 : 0x7fffffff));
    sctpb_tick(1000);
  }
  CHECK(sctpb_send(0, 10)); /* another rest: its own first step */
  sctptt_ack(sctptt_tsn(1));
  sctpb_a.s.cwnd = 12000;
  sctpb_tick(1000);
  CHECK(sctpb_a.s.cwnd == 6000 && sctpb_a.s.ssthresh == 12000);
}

/* RFC 9260 7.2.1: a window that is not above 4 PMDCS is not reduced, so
 * slow start goes on after a rest. */
static void test_sctptt_idle_small(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 12));
  sctptt_ack(sctptt_tsn(0));
  CHECK(sctpb_a.s.cwnd <= 4480);
  sctpb_tick(3000);
  CHECK(sctpb_send(0, 12));
  CHECK(sctpb_a.s.cwnd >= 4344 && sctpb_a.s.ssthresh == 0x7fffffff);
  sctptt_ack(sctptt_tsn(1));
  sctpb_a.s.cwnd = 4480; /* nor one that is just there */
  sctpb_tick(3000);
  CHECK(sctpb_a.s.cwnd == 4480 && sctpb_a.s.ssthresh == 0x7fffffff);
}

/* 8261-015, 8831-002. */
static void test_sctptt_path_changed(void) {
  sctpb_up(0);
  sctpb_a.s.cwnd     = 1;
  sctpb_a.s.ssthresh = 1;
  sctp_path_changed(&sctpb_a.s);
  CHECK(sctpb_a.s.cwnd == 4344 && sctpb_a.s.ssthresh > 1 << 30);
}

void test_sctp_tx(void) {
  test_sctptt_fragments();
  test_sctptt_refused();
  test_sctptt_store_full();
  test_sctptt_initial_window();
  test_sctptt_window_growth();
  test_sctptt_rto();
  test_sctptt_timeout();
  test_sctptt_timer_follows_acks();
  test_sctptt_timer_follows_rto();
  test_sctptt_gives_up();
  test_sctptt_fast_retransmit();
  test_sctptt_repeated_sack();
  test_sctptt_reneged();
  test_sctptt_one_sack_a_packet();
  test_sctptt_reneged_for_ever();
  test_sctptt_old_sack();
  test_sctptt_unsent_acked();
  test_sctptt_malformed_sack();
  test_sctptt_zero_window();
  test_sctptt_idle_window();
  test_sctptt_idle_ticks();
  test_sctptt_idle_small();
  test_sctptt_path_changed();
}
