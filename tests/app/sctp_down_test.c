#include "app/sctp_bench.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Ending, keeping alive, packets of no association, and RFC 9653:
 * RFC 9260 8, 9. */

static sctpb_end sctpdn_was;

static void sctpdn_one(u32 tag, u8 type, u8 flags) {
  sctpb_pkt(tag);
  sctpb_chunk(type, flags);
  sctpb_feed();
}

static void sctpdn_shutdown_in(u32 cum) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(7, 0);
  sctpb_u32(cum);
  sctpb_feed();
}

static u32 sctpdn_tag(usz i) { return be_get_be32(sctpb_a.out[i] + 4); }

static void sctpdn_close(void) {
  sctp_shutdown(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
}

/* 9260-184/190: our data first, then SHUTDOWN, and SHUTDOWN COMPLETE alone
 * in its packet. */
static void test_sctpdn_shutdown(void) {
  u8 t;
  sctpb_up(0);
  CHECK(sctpb_send(1, 10));
  sctpb_clear(&sctpb_a);
  sctpdn_close();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_PENDING && sctpb_a.nout == 0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_sack(sctpb_a.my_tsn, 1 << 20);
  sctpb_feed();
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_SENT && sctpb_count(7) == 1);
  CHECK(sctpb_word(sctpb_sent(7), 0) == 999);
  sctpb_clear(&sctpb_a);
  sctpdn_one(sctpb_a.my_tag, 8, 0);
  (void)sctpb_at(0, 0, &t);
  CHECK(sctpb_a.nout == 1 && t == 14 && sctpb_a.outn[0] == 16);
  CHECK(sctpdn_tag(0) == SCTPB_PEER_TAG && sctpb_a.out[0][13] == 0);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_SHUTDOWN);
}

/* 9260-185/188: T2 repeats SHUTDOWN, DATA gets one at once. */
static void test_sctpdn_shutdown_repeated(void) {
  sctpb_up(0);
  sctpdn_close();
  sctpb_tick(1000);
  CHECK(sctpb_count(7) == 2);
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, 3, 4);
  sctpb_feed();
  CHECK(sctpb_a.nmsg == 1 && sctpb_count(7) == 1 && sctpb_count(3) == 1);
  CHECK(sctpb_word(sctpb_sent(7), 0) == 1000);
  CHECK(sctpb_a.s.tm[SCTP_T2] == sctpb_a.now + sctpb_a.s.rto);
  for (u32 i = 0; i < 11; i++) {
    CHECK(sctpb_a.downs == 0);
    sctpb_a.now = sctpb_a.s.tm[SCTP_T2];
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  }
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_TIMEOUT);
}

/* 9260-053/186/187/191/172: the peer ends it: what is left goes out
 * first, gap acknowledgments stand. */
static void test_sctpdn_shutdown_received(void) {
  sctpb_up(0);
  CHECK(sctpb_send(1, 2500));
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(3, 0);
  sctpb_u32(sctpb_a.my_tsn - 1);
  sctpb_u32(1 << 20);
  sctpb_u32(0x00010000);
  sctpb_u32(0x00020002);
  sctpb_feed();
  CHECK(sctpb_a.s.flight == 1104 + 16 + 324);
  sctpdn_shutdown_in(sctpb_a.my_tsn);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_RECEIVED);
  CHECK(sctpb_a.s.flight == 16 + 324 && !sctpb_send(1, 1));
  sctpb_clear(&sctpb_a);
  sctpdn_shutdown_in(sctpb_a.my_tsn + 2);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_ACK_SENT);
  CHECK(sctpb_count(8) == 1 && !sctpb_a.s.tm[SCTP_THB]);
  sctpb_tick(1000);
  CHECK(sctpb_count(8) == 2);
  sctpdn_one(sctpb_a.my_tag, 14, 0);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_SHUTDOWN);
}

/* 9260-189: both at once. */
static void test_sctpdn_shutdown_crossing(void) {
  sctpb_up(0);
  sctpdn_close();
  sctpdn_shutdown_in(sctpb_a.my_tsn - 1);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_SHUT_ACK_SENT);
  CHECK(sctpb_count(8) == 1);
  sctpdn_one(sctpb_a.my_tag, 8, 0);
  CHECK(sctpb_a.downs == 1 && sctpb_count(14) == 1);
}

/* SHUTDOWN for a TSN never sent (9260-129). */
static void test_sctpdn_shutdown_forged(void) {
  sctpb_up(0);
  sctpdn_shutdown_in(sctpb_a.my_tsn);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_ERROR);
}

/* 9260-182/052. */
static void test_sctpdn_abort_out(void) {
  sctpb_up(0);
  sctp_abort(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  CHECK(sctpb_a.nout == 1 && be_get_be16(sctpb_sent(6).p) == 12);
  CHECK(sctpdn_tag(0) == SCTPB_PEER_TAG && sctpb_a.out[0][13] == 0);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_LOCAL);
  sctp_abort(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  CHECK(sctpb_a.nout == 1 && sctpb_a.downs == 1);
}

/* 9260-049: with a SACK owed and data waiting, by our wish and by an error
 * found behind DATA: no packet with an ABORT has DATA, and nothing follows
 * the ABORT in it. */
static void test_sctpdn_abort_comes_last(void) {
  for (int error = 0; error < 2; error++) {
    int aborts = 0;
    sctpb_up(0);
    CHECK(sctpb_send(1, 60000)); /* more than cwnd lets out */
    sctpb_clear(&sctpb_a);
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_data(1000, 1, 0, 3, 4);
    if (error) {
      sctpb_chunk(7, 0); /* SHUTDOWN for a TSN never sent */
      sctpb_u32(sctpb_a.my_tsn + 5000);
    }
    sctpb_feed();
    sctp_abort(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
    for (usz i = 0; i < sctpb_a.nout; i++) {
      int data = 0, ended = 0;
      u8  t;
      for (usz k = 0; sctpb_at(i, k, &t).p; k++) {
        CHECK(!ended);
        data |= t == 0;
        ended |= t == 6;
      }
      CHECK(!(data & ended));
      aborts += ended;
    }
    CHECK(aborts == 1 && sctpb_a.downs == 1);
  }
}

/* 9260-050/051/060/176, CVE-2021-3772: our tag without T, the peer's
 * with; no answer. */
static void test_sctpdn_abort_in(void) {
  static const struct {
    int mine;
    u8  flags;
    int ends;
  } c[] = {{1, 0, 1}, {1, 1, 0}, {0, 0, 0}, {0, 1, 1}};
  for (usz i = 0; i < 4; i++) {
    for (u8 type = 6; type <= 14; type += 8) {
      sctpb_up(0);
      sctpdn_one(c[i].mine ? sctpb_a.my_tag : SCTPB_PEER_TAG, type, c[i].flags);
      CHECK(sctpb_a.downs == (type == 6 && c[i].ends) && !sctpb_a.nout);
    }
  }
  CHECK(sctpb_a.why != SCTP_DOWN_ABORT); /* 9260-177: that was a 14 */
}

/* CVE-2026-89479, CVE-2026-98548: chunks after the one that ended it. */
static void test_sctpdn_after_the_end(void) {
  sctpb_up(0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(6, 0);
  sctpb_data(1000, 1, 0, 3, 4);
  sctpb_chunk(7, 0);
  sctpb_u32(0);
  sctpb_chunk(8, 0);
  sctpb_feed();
  CHECK(sctpb_a.downs == 1 && !sctpb_a.nout && !sctpb_a.nmsg);
  for (usz i = 0; i < SCTP_TIMERS; i++) {
    CHECK(sctpb_a.s.tm[i] == 0);
  }
}

/* 9260-179/180/181, 9653-007: packets of no association. */
static void test_sctpdn_out_of_the_blue(void) {
  static const struct {
    u8 in, out; /* 0xff: silence */
  } c[] = {{0, 6}, {3, 6},     {4, 6},     {7, 6},    {8, 14},
           {9, 6}, {11, 0xff}, {14, 0xff}, {6, 0xff}, {200, 6}};
  for (usz i = 0; i < 10; i++) {
    u8 t;
    sctpb_init(&sctpb_a, 1);
    sctpdn_one(4242, c[i].in, 0);
    (void)sctpb_at(0, 0, &t);
    CHECK(t == c[i].out && sctpb_a.nout == (c[i].out != 0xff));
    if (sctpb_a.nout) {
      CHECK(sctpdn_tag(0) == 4242 && sctpb_a.out[0][13] == 1);
      CHECK(be_get_be32(sctpb_a.out[0] + 8) != 0);
    }
  }
  sctpb_init(&sctpb_a, 0);
  sctpb_pkt(4242); /* ABORT anywhere in the packet */
  sctpb_chunk(4, 0);
  sctpb_chunk(6, 0);
  sctpb_feed();
  sctpb_pkt(4242);
  sctpb_chunk(9, 0);
  sctpb_u32(0x00030008);
  sctpb_u32(0);
  sctpb_feed();
  CHECK(sctpb_a.nout == 0);
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctpb_clear(&sctpb_a);
  sctpdn_one(4242, 8, 0); /* SHUTDOWN ACK while setting up */
  CHECK(sctpb_count(14) == 1 && sctpdn_tag(0) == 4242);
  CHECK(sctp_state(&sctpb_a.s) == SCTP_COOKIE_WAIT);
}

/* 9260-048: the information comes back unchanged. */
static void test_sctpdn_heartbeat_answered(void) {
  sctpb_up(0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(4, 0);
  sctpb_u32(0x00010009);
  sctpb_u32(0xdeadbeef);
  sctpb_u8(0x77);
  sctpb_feed();
  CHECK(sctpb_sent(5).n == 9);
  CHECK(sctpb_word(sctpb_sent(5), 4) == 0xdeadbeef);
  CHECK(sctpb_sent(5).p[8] == 0x77);
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag); /* too long to answer beside a SACK */
  sctpb_chunk(4, 0);
  sctpb_fill(1, 1110);
  sctpb_feed();
  CHECK(sctpb_a.nout == 0);
}

/* The next HEARTBEAT is sent between 30 s + RTO/2 and 30 s + 3 RTO/2. */
static void sctpdn_until_heartbeat(void) {
  u64 t = sctpb_a.now;
  while (!sctpb_count(4) && sctpb_a.now < t + 90000) {
    sctpb_tick(10);
  }
  CHECK(sctpb_count(4) == 1);
}

/* 9260-170/171/173: idle heartbeats measure the path; only the answer to
 * the one that is out counts. */
static void test_sctpdn_heartbeat_sent(void) {
  u8         info[20];
  wired_span b;
  sctpb_up(0);
  sctpb_tick(30400);
  CHECK(sctpb_a.nout == 0);
  sctpdn_until_heartbeat();
  CHECK(sctpb_a.now <= 1000000 + 31500 + 10);
  b = sctpb_sent(4);
  CHECK(b.n == 20 && sctpb_word(b, 0) == 0x00010014);
  bytes_memcpy(info, b.p, 20);
  sctpb_a.now += 300;
  sctpb_a.s.errors = 3;
  info[19] ^= 1;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(5, 0);
  sctpb_bytes(info, 20);
  sctpb_feed();
  CHECK(sctpb_a.s.errors == 3);
  info[19] ^= 1;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(5, 0);
  sctpb_bytes(info, 20);
  sctpb_feed();
  CHECK(sctpb_a.s.errors == 0 && sctpb_a.s.srtt8 == 300 * 8);
  CHECK(sctpb_a.s.rto == 1000 && !sctpb_a.s.tm[SCTP_THBACK]);
  sctpdn_was = sctpb_a;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(5, 0);
  sctpb_bytes(info, 20);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctpdn_was));
}

/* 9260-169: a peer that left without a word. */
static void test_sctpdn_heartbeats_unanswered(void) {
  sctpb_up(0);
  sctpb_tick(20 * 60 * 1000);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_TIMEOUT);
  CHECK(sctpb_count(4) == 11);
}

static int sctpdn_sum_zero(usz i) {
  return be_get_be32(sctpb_a.out[i] + 8) == 0;
}

static void sctpdn_feed_sum(u32 sum) {
  u8         b[256];
  wired_span p = sctpb_done();
  bytes_memcpy(b, p.p, p.n);
  be_put_be32(b + 8, sum);
  sctp_on_packet(&sctpb_a.s, sctpb_a.now, wired_span_of(b, p.n), &sctpb_ioa);
}

/* 9653-005/009/010/011/012: zero both ways when both declared it, and
 * only then. */
static void test_sctpdn_zero_checksum(void) {
  for (int zero = 0; zero < 2; zero++) {
    sctpb_up(zero);
    CHECK(sctpb_send(1, 10));
    CHECK(sctpdn_sum_zero(0) == zero);
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_data(1000, 1, 0, 3, 4);
    sctpdn_feed_sum(0);
    CHECK(sctpb_a.nmsg == (usz)zero);
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_data(1001, 1, 1, 3, 4);
    sctpdn_feed_sum(1);
    CHECK(sctpb_a.nmsg == (usz)zero);
    sctpb_clear(&sctpb_a);
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_data(1000 + (u32)zero, 1, (u16)zero, 3, 4);
    sctpb_feed();
    CHECK(sctpb_a.nmsg == 1);
  }
}

/* 9653-003/005: a parameter of another length or method declares
 * nothing. */
static void test_sctpdn_zero_checksum_declared_wrong(void) {
  static const u32 p[3][3] = {
      {0x80010008, 2, 0}, {0x8001000c, 1, 0}, {0x80010004, 0x80ff0004, 0}};
  for (usz i = 0; i < 3; i++) {
    sctpb_init(&sctpb_a, 1);
    sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
    sctpb_a.my_tag = sctpb_word(sctpb_sent(1), 0);
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_chunk(2, 0);
    sctpb_init_body(9, 1500, 9, 9, 1000);
    sctpb_u32(0x00070008);
    sctpb_u32(1);
    sctpb_u32(p[i][0]);
    sctpb_u32(p[i][1]);
    if (i == 1) {
      sctpb_u32(0);
    }
    sctpb_feed();
    sctpdn_one(sctpb_a.my_tag, 11, 0);
    sctpb_clear(&sctpb_a);
    CHECK(sctpb_send(1, 10) && !sctpdn_sum_zero(0));
  }
}

/* A callback that ends the association, and one that sends. */
static void sctpdn_hook_abort(void) {
  sctp_abort(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  CHECK(sctpb_a.nout == 0); /* not before the call it came from is done */
}

static void sctpdn_hook_reset_abort(void) {
  if (sctpb_a.nreset) {
    sctpdn_hook_abort();
  }
}

/* The same from on_reset when the call is about to end: the reset waited for
 * data that came just now. */
static void test_sctpdn_abort_in_reset(void) {
  sctpb_up(0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(130, 0); /* RFC 6525 4.1: up to TSN 1000, stream 5 */
  sctpb_u32(0x000d0012);
  sctpb_u32(SCTPB_PEER_TSN);
  sctpb_u32(0);
  sctpb_u32(1000);
  sctpb_u16(5);
  sctpb_feed();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 5, 0, 3, 4);
  sctpb_clear(&sctpb_a);
  sctpb_a.hook = sctpdn_hook_reset_abort;
  sctpb_feed();
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.nreset == 1);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_LOCAL);
  CHECK(sctpb_a.nout == 1 && sctpb_count(6) == 1 && sctpb_count(130) == 0);
}

static void sctpdn_hook_send(void) { CHECK(sctpb_send(1, 5)); }

static void test_sctpdn_callbacks(void) {
  sctpb_up(0);
  sctpb_a.hook = sctpdn_hook_abort;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, 3, 4);
  sctpb_data(1001, 1, 1, 3, 4);
  sctpb_feed();
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.downs == 1);
  CHECK(sctpb_a.nout == 1 && sctpb_count(6) == 1);
  sctpb_up(0);
  sctpb_a.hook = sctpdn_hook_send;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, 3, 4);
  sctpb_data(1001, 1, 1, 3, 4);
  sctpb_feed();
  CHECK(sctpb_a.nmsg == 2 && sctpb_count(0) == 2 && sctpb_a.nout == 1);
}

void test_sctp_down(void) {
  test_sctpdn_shutdown();
  test_sctpdn_shutdown_repeated();
  test_sctpdn_shutdown_received();
  test_sctpdn_shutdown_crossing();
  test_sctpdn_shutdown_forged();
  test_sctpdn_abort_out();
  test_sctpdn_abort_comes_last();
  test_sctpdn_abort_in();
  test_sctpdn_after_the_end();
  test_sctpdn_out_of_the_blue();
  test_sctpdn_heartbeat_answered();
  test_sctpdn_heartbeat_sent();
  test_sctpdn_heartbeats_unanswered();
  test_sctpdn_zero_checksum();
  test_sctpdn_zero_checksum_declared_wrong();
  test_sctpdn_callbacks();
  test_sctpdn_abort_in_reset();
}
