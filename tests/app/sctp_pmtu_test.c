#include "app/sctp_bench.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Path MTU discovery: RFC 8899, RFC 8261 6.1, RFC 8831 5, RFC 4820. */

static void sctpmt_up(u16 max) {
  sctpb_offer(max, 0);
  sctpb_up(0);
}

static void sctpmt_join(u16 max, usz path) {
  sctpb_offer(max, 0);
  sctpb_join(0);
  sctpb_path(path);
}

static usz sctpmt_size(usz i) { return i < sctpb_a.nout ? sctpb_a.outn[i] : 0; }

/* Packet i is a probe of n bytes: HEARTBEAT and PAD, nothing else. */
static int sctpmt_probe(usz i, usz n) {
  u8         t[3];
  wired_span hb = sctpb_at(i, 0, &t[0]), pad = sctpb_at(i, 1, &t[1]);
  (void)sctpb_at(i, 2, &t[2]);
  return sctpmt_size(i) == n && t[0] == 4 && t[1] == 132 && t[2] == 0xff &&
         12 + 4 + hb.n + 4 + pad.n == n && sctpb_word(pad, 0) == 0;
}

/* The Flags of chunk k of packet i. */
static int sctpmt_flags(usz i, usz k) {
  u8 t;
  return sctpb_at(i, k, &t).p[-3];
}

/* The peer's answer to packet i, with its info changed by x. */
static void sctpmt_answer(usz i, u8 x) {
  u8         t;
  wired_span hb = sctpb_at(i, 0, &t);
  u8         info[64];
  CHECK(hb.n <= sizeof info);
  bytes_memcpy(info, hb.p, hb.n);
  info[hb.n - 1] ^= x;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(5, 0);
  sctpb_bytes(info, hb.n);
  sctpb_feed();
}

/* 8261-004, 8831-003, 9260-168: the probes on the wire (RFC 8261 6.2: PAD
 * with HEARTBEAT): the base first (RFC 8899 5.2), then larger ones, a tick
 * apart. */
static void test_sctpmt_search(void) {
  static const u16 want[] = {1132, 1192, 1212, 1312, 1332,
                             1352, 1404, 1412, 1424, 1432};
  sctpmt_up(SCTP_PKT_MAX);
  CHECK(sctpb_a.nout == 0);
  for (usz i = 0; i < 10; i++) {
    sctpb_clear(&sctpb_a);
    sctpb_tick(10);
    CHECK(sctpb_a.nout == 1 && sctpmt_probe(0, want[i]));
    CHECK(sctpmt_flags(0, 1) == 0); /* RFC 4820 3 */
    CHECK(sctpb_a.s.plpmtu == (i ? want[i - 1] : SCTP_MTU));
    sctpmt_answer(0, 0);
    CHECK(sctpb_a.nout == 1 && sctpb_a.s.plpmtu == want[i]);
  }
  sctpb_clear(&sctpb_a);
  sctpb_tick(20000);
  CHECK(sctpb_a.nout == 0 || sctpmt_size(0) < 100); /* plain HEARTBEATs */
}

/* No larger than the caller can carry, whatever that is. */
static void test_sctpmt_limit(void) {
  static const u16 max[][2] = {{1412, 1412}, {1303, 1300}, {1140, 1140}};
  for (usz i = 0; i < 3; i++) {
    sctpmt_join(max[i][0], 1500);
    sctpb_run(1000);
    CHECK(sctpb_a.s.plpmtu == max[i][1] && sctpb_b.s.plpmtu == max[i][1]);
  }
  for (u16 off = 0; off <= SCTP_MTU; off = (u16)(off + SCTP_MTU)) {
    sctpmt_up(off);
    sctpb_tick(40000);
    for (usz i = 0; i < sctpb_a.nout; i++) {
      CHECK(sctpmt_size(i) < 100);
    }
  }
}

/* RFC 8899 4.1: only an answer to this very probe counts. */
static void test_sctpmt_nonce(void) {
  sctpmt_up(SCTP_PKT_MAX);
  sctpb_tick(10);
  sctpmt_answer(0, 1);
  CHECK(sctpb_a.s.pm_st == SCTP_PM_BASE);
  sctpmt_answer(0, 0);
  CHECK(sctpb_a.s.pm_st == SCTP_PM_SEARCH);
  sctpmt_answer(0, 0); /* a second time, with no probe out */
  CHECK(sctpb_a.s.pm_st == SCTP_PM_SEARCH && sctpb_a.s.plpmtu == SCTP_MTU);
}

/* RFC 8899 5.1: PROBE_TIMER over 15 s, MAX_PROBES 3, then the last size
 * confirmed; PMTU_RAISE_TIMER 600 s. A lost probe costs nothing: no change
 * of cwnd (4.1), no strike against the peer. */
static void test_sctpmt_smaller_path(void) {
  u32 cwnd;
  sctpmt_join(SCTP_PKT_MAX, 1352);
  cwnd = sctpb_a.s.cwnd;
  sctpb_run(1000);
  CHECK(sctpb_a.s.plpmtu == 1352 && sctpb_a.s.pm_st == SCTP_PM_SEARCH);
  sctpb_run(46000);
  CHECK(sctpb_a.s.pm_st == SCTP_PM_SEARCH && sctpb_a.s.pm_count == 2);
  sctpb_run(3000);
  CHECK(sctpb_a.s.pm_st == SCTP_PM_DONE && sctpb_a.s.plpmtu == 1352);
  CHECK(sctpb_a.s.cwnd == cwnd && sctpb_a.s.errors == 0);
  sctpb_path(1500);
  sctpb_run(590000);
  CHECK(sctpb_a.s.plpmtu == 1352);
  sctpb_run(20000);
  CHECK(sctpb_a.s.plpmtu == SCTP_PKT_MAX && sctpb_a.downs == 0);
}

/* RFC 8899 5.2, ERROR: not even the base gets through; data goes on in the
 * size it had, and the base is asked for again later. */
static void test_sctpmt_base_lost(void) {
  sctpmt_join(SCTP_PKT_MAX, 1100);
  sctp_path_changed(&sctpb_a.s);
  sctpb_run(60000);
  CHECK(sctpb_a.s.pm_st == SCTP_PM_ERROR && sctpb_a.s.plpmtu == SCTP_MTU);
  CHECK(sctpb_send(1, 100));
  sctpb_path(1500);
  sctpb_run(610000);
  CHECK(sctpb_a.s.plpmtu == SCTP_PKT_MAX && sctpb_b.nmsg == 1);
}

/* What is sent now: two chunks fill a packet, and each alone still fits one
 * of SCTP_MTU. Nothing but probes is larger than what was confirmed. */
static void test_sctpmt_data(void) {
  usz large = 0;
  u8  t;
  sctpmt_join(1412, 1500);
  sctpb_run(1000);
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(1, 20000));
  for (usz i = 0; i < sctpb_a.nout; i++) {
    CHECK(sctpmt_size(i) <= 1412);
    CHECK(sctpb_at(i, 0, &t).n + 16 <= SCTP_MTU && t == 0);
    large += sctpmt_size(i) > SCTP_MTU;
  }
  CHECK(large > 1 && sctpmt_size(0) > 1380);
  sctpb_run(2000);
  CHECK(sctpb_b.nmsg == 1 && sctpb_b.msg[0].n == 20000);
}

static usz sctpmt_large(void) {
  usz n = 0;
  u8  t;
  for (usz i = 0; i < sctpb_a.nout; i++) {
    (void)sctpb_at(i, 0, &t);
    n += sctpmt_size(i) > SCTP_MTU && t != 4;
  }
  return n;
}

/* 8261-005/016, RFC 8899 4.3: the path gets smaller without a word. What
 * was lost goes again in packets of the base size at once, and after three
 * losses everything does. */
static void test_sctpmt_black_hole(void) {
  for (usz wait = 0; wait < 2; wait++) { /* one large message, or many */
    sctpmt_join(1412, 1500);
    sctpb_run(1000);
    sctpb_path(1140);
    for (usz i = 0; i < 10; i++) {
      CHECK(sctpb_send(1, wait ? 1500 : 6000));
      sctpb_run(3000);
    }
    sctpb_run(20000);
    CHECK(sctpb_b.nmsg == 10 && sctpb_a.downs == 0);
    CHECK(sctpb_a.s.plpmtu == SCTP_MTU);
    sctpb_clear(&sctpb_a);
    CHECK(sctpb_send(1, 6000) && sctpmt_large() == 0);
  }
}

/* Losses that have nothing to do with the size do not count as long as
 * large packets get through. */
static void test_sctpmt_plain_loss(void) {
  sctpmt_join(1412, 1500);
  sctpb_run(1000);
  sctpb_link(30, 0, 5);
  for (usz i = 0; i < 40; i++) {
    (void)sctpb_send(1, 20000);
    sctpb_run(1000);
  }
  CHECK(sctpb_a.s.plpmtu == 1412 && sctpb_b.nmsg > 30);
}

/* RFC 8261 6.1: another path: back to the base, and the search starts
 * over. */
static void test_sctpmt_path_changed(void) {
  sctpmt_join(1412, 1500);
  sctpb_run(1000);
  sctp_path_changed(&sctpb_a.s);
  CHECK(sctpb_a.s.plpmtu == SCTP_MTU && sctpb_a.s.pm_st == SCTP_PM_BASE);
  sctpb_path(1332);
  sctpb_run(1000);
  CHECK(sctpb_a.s.plpmtu == 1332);
  sctpb_plain();
  sctpb_join(0); /* without probes it stays so */
  sctp_path_changed(&sctpb_a.s);
  sctpb_run(1000);
  CHECK(sctpb_a.s.pm_st == SCTP_PM_OFF && !sctpb_a.s.tm[SCTP_TPMTU]);
}

/* RFC 4820 4: PAD is taken without a word, and a probe of the peer's is
 * answered like any HEARTBEAT. */
static void test_sctpmt_peer_probe(void) {
  sctpb_plain();
  sctpb_up(0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(4, 0);
  sctpb_u32(0x0001000c);
  sctpb_u32(0x01020304);
  sctpb_u32(0x05060708);
  sctpb_chunk(132, 0);
  sctpb_fill(0, 1380);
  sctpb_feed();
  CHECK(sctpb_a.nout == 1 && sctpmt_size(0) == 28);
  CHECK(sctpb_sent(5).n == 12 && sctpb_word(sctpb_sent(5), 8) == 0x05060708);
}

void test_sctp_pmtu(void) {
  test_sctpmt_search();
  test_sctpmt_limit();
  test_sctpmt_nonce();
  test_sctpmt_smaller_path();
  test_sctpmt_base_lost();
  test_sctpmt_data();
  test_sctpmt_black_hole();
  test_sctpmt_plain_loss();
  test_sctpmt_path_changed();
  test_sctpmt_peer_probe();
  sctpb_plain();
}
