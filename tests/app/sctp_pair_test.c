#include "app/sctp_bench.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Two associations over a link that loses and swaps packets: what was
 * sent arrives whole, once and in order, or is skipped where the message
 * allows it. */

#define SCTPPA_N 120

static u32 sctppa_sum[SCTPPA_N];
static usz sctppa_len[SCTPPA_N];
static u8  sctppa_buf[SCTP_MSG_MAX];

/* Message i, each with its own length and bytes, its number in front. */
static wired_span sctppa_msg(u32 i) {
  usz n = i % 20 == 7 ? SCTP_MSG_MAX - i : 4 + (i * 977u) % 3000;
  for (usz k = 0; k < n; k++) {
    sctppa_buf[k] = (u8)(i * 31 + k * 7 + (k >> 8));
  }
  be_put_be32(sctppa_buf, i);
  sctppa_len[i] = n;
  sctppa_sum[i] = sctpb_sum(wired_span_of(sctppa_buf, n));
  return wired_span_of(sctppa_buf, n);
}

/* Send SCTPPA_N messages from A on two streams, as room allows. */
static void sctppa_send_all(int un, u16 kind, u32 value) {
  u32 i = 0;
  for (u32 step = 0; i < SCTPPA_N && step < 60000; step++) {
    const sctp_sendopt o = {
        .sid       = (u16)(i % 2),
        .ppid      = 53,
        .unordered = un,
        .pr_kind   = kind,
        .pr_value  = value};
    if (sctp_send(&sctpb_a.s, sctpb_a.now, &o, sctppa_msg(i), &sctpb_ioa)) {
      i++;
    } else {
      sctpb_run(10);
    }
  }
  CHECK(i == SCTPPA_N);
}

static void sctppa_settle(void) {
  for (u32 i = 0; i < 3000 && sctpb_a.s.tx_una != sctpb_a.s.tx_end; i++) {
    sctpb_run(100);
  }
  CHECK(sctpb_a.s.tx_una == sctpb_a.s.tx_end);
}

static void sctppa_check(int all, int ordered) {
  u32 last[2] = {0, 0};
  u8  seen[SCTPPA_N];
  bytes_memset(seen, 0, sizeof seen);
  CHECK(sctpb_b.nmsg <= SCTPPA_N && (!all || sctpb_b.nmsg == SCTPPA_N));
  for (usz k = 0; k < sctpb_b.nmsg; k++) {
    const sctpb_msg* m = &sctpb_b.msg[k];
    u32              i = be_get_be32(m->head);
    CHECK(i < SCTPPA_N && !seen[i]);
    seen[i] = 1;
    CHECK(m->n == sctppa_len[i] && m->sum == sctppa_sum[i]);
    CHECK(m->sid == i % 2 && (!ordered || i + 1 > last[i % 2]));
    last[i % 2] = i + 1;
  }
}

static void test_sctppa_reliable(void) {
  static const u32 link[4][2] = {{0, 0}, {20, 100}, {100, 300}, {200, 0}};
  for (u32 i = 0; i < 4; i++) {
    for (int un = 0; un < 2; un++) {
      sctpb_join(i % 2 == 0);
      sctpb_link(link[i][0], link[i][1], i + 5);
      sctppa_send_all(un, SCTP_PR_NONE, 0);
      sctppa_settle();
      sctppa_check(1, !un);
      CHECK(sctpb_b.s.rx_nfree == SCTP_RX_BLOCKS);
    }
  }
}

/* RFC 9260 1.6, 3.3.2: tags and TSNs are only numbers. The same link gives
 * the same packets whatever they are, over the wrap as well. */
static void test_sctppa_any_numbers(void) {
  static const u32 c[][2] = {{0x12345678, 1000},       {1, 1},
                             {0xfffffffe, 0xfffffff0}, {0x80000000, 0x7ffffff0},
                             {0x7fffffff, 0x80000003}, {0xabcdef01, 0}};
  u64              first  = 0;
  for (u32 i = 0; i < 6; i++) {
    sctpb_join_at(c[i][0], c[i][1]);
    CHECK(sctpb_a.s.my_tag == c[i][0] && sctpb_a.s.my_itsn == c[i][1]);
    sctpb_link(50, 200, 9);
    sctppa_send_all(0, SCTP_PR_NONE, 0);
    sctppa_settle();
    sctppa_check(1, 1);
    first = i ? first : sctpb_flow_sum();
    CHECK(sctpb_flow_sum() == first);
  }
}

static void test_sctppa_partial(void) {
  for (int un = 0; un < 2; un++) {
    for (u16 kind = SCTP_PR_RTX; kind <= SCTP_PR_TTL; kind++) {
      sctpb_join(1);
      sctpb_link(50, 100, 11);
      sctppa_send_all(un, kind, kind == SCTP_PR_RTX ? 0 : 300);
      sctppa_settle();
      sctppa_check(0, !un);
      CHECK(sctpb_b.nmsg > SCTPPA_N / 10 && sctpb_b.nmsg < SCTPPA_N);
      CHECK(sctpb_b.s.rx_nfree == SCTP_RX_BLOCKS);
    }
  }
}

/* Setup through loss, from both sides at once and from one. */
static void test_sctppa_setup_under_loss(void) {
  for (u32 seed = 1; seed < 30; seed++) {
    sctpb_join(0); /* nothing left on the link */
    sctpb_link(200, 100, seed);
    sctpb_init(&sctpb_a, 1);
    sctpb_init(&sctpb_b, 1);
    sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
    if (seed % 2) {
      sctp_connect(&sctpb_b.s, sctpb_b.now, &sctpb_iob);
    }
    sctpb_run(200000);
    CHECK(sctp_state(&sctpb_a.s) == SCTP_ESTABLISHED);
    CHECK(sctp_state(&sctpb_b.s) == SCTP_ESTABLISHED);
    CHECK(sctpb_a.ups == 1 && sctpb_b.ups == 1);
    CHECK(!sctpb_a.downs && !sctpb_b.downs);
  }
}

/* Reset and use a stream again and again, both ends, through loss. */
static void test_sctppa_resets_under_loss(void) {
  sctpb_join(0);
  sctpb_link(100, 200, 3);
  for (u32 i = 0; i < 40; i++) {
    const sctp_sendopt o = {.sid = 4, .ppid = 53};
    CHECK(sctp_send(&sctpb_a.s, sctpb_a.now, &o, sctppa_msg(i), &sctpb_ioa));
    CHECK(sctp_send(&sctpb_b.s, sctpb_b.now, &o, sctppa_msg(i), &sctpb_iob));
    CHECK(sctp_reset_out(&sctpb_a.s, sctpb_a.now, 4, &sctpb_ioa));
    CHECK(sctp_reset_out(&sctpb_b.s, sctpb_b.now, 4, &sctpb_iob));
    for (u32 k = 0; k < 2000 && (sctp_resetting(&sctpb_a.s, 4) ||
                                 sctp_resetting(&sctpb_b.s, 4));
         k++) {
      sctpb_run(100);
    }
  }
  CHECK(sctpb_a.nmsg == 40 && sctpb_b.nmsg == 40);
  CHECK(sctpb_a.nreset == 40 && sctpb_b.nreset == 40);
}

/* Shutdown with data under way loses none of it. */
static void test_sctppa_shutdown_under_loss(void) {
  for (u32 seed = 1; seed < 10; seed++) {
    const sctp_sendopt o = {.sid = 1, .ppid = 53};
    sctpb_join(0);
    sctpb_link(150, 100, seed);
    CHECK(sctp_send(&sctpb_a.s, sctpb_a.now, &o, sctppa_msg(7), &sctpb_ioa));
    sctp_shutdown(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
    if (seed % 2) {
      sctp_shutdown(&sctpb_b.s, sctpb_b.now, &sctpb_iob);
    }
    sctpb_run(400000);
    CHECK(sctpb_b.nmsg == 1 && sctpb_b.msg[0].sum == sctppa_sum[7]);
    CHECK(sctpb_a.downs == 1 && sctpb_b.downs == 1);
  }
}

/* B starts over while A still has the old association. */
static void test_sctppa_peer_restarts(void) {
  sctpb_join(0);
  CHECK(sctpb_send(1, 100));
  sctpb_run(100);
  sctpb_init(&sctpb_b, 0);
  sctpb_b.now = sctpb_a.now;
  sctp_connect(&sctpb_b.s, sctpb_b.now, &sctpb_iob);
  sctpb_run(100);
  CHECK(sctpb_a.ups == 2 && sctpb_a.why == SCTP_DOWN_RESTART);
  CHECK(sctpb_b.ups == 1);
  CHECK(sctpb_send(1, 100));
  sctpb_run(100);
  CHECK(sctpb_b.nmsg == 1);
}

/* The struct is what 16 peers cost. */
static void test_sctppa_size(void) { CHECK(sizeof(sctp) <= 512 * 1024); }

void test_sctp_pair(void) {
  test_sctppa_reliable();
  test_sctppa_any_numbers();
  test_sctppa_partial();
  test_sctppa_setup_under_loss();
  test_sctppa_resets_under_loss();
  test_sctppa_shutdown_under_loss();
  test_sctppa_peer_restarts();
  test_sctppa_size();
}
