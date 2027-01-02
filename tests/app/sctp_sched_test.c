#include "app/sctp_bench.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "test.h"

/* Weighted fair queueing of the streams: RFC 8831 6.4, RFC 8260 3.6. */

static u32 sctpst_bytes[8]; /* sent on each stream */
static u16 sctpst_first[8]; /* the order in which they came first */
static usz sctpst_nfirst;

static void sctpst_up(int idata) {
  sctpb_offer(0, idata);
  sctpb_up_ext(0, 1 + idata, 1 << 20, SCTPB_PEER_TSN);
  sctpb_plain();
  sctpb_a.s.cwnd = 1; /* one packet per SACK */
  sctpst_nfirst  = 0;
  for (usz i = 0; i < 8; i++) {
    sctpst_bytes[i] = 0;
  }
}

static int sctpst_send(u16 sid, u16 weight, usz n) {
  const sctp_sendopt o = {.sid = sid, .ppid = 51, .weight = weight};
  return sctpb_send_opt(&o, n);
}

static void sctpst_note(wired_span b, usz hdr) {
  u16 sid = be_get_be16(b.p + 4);
  if (!sctpst_bytes[sid]) {
    sctpst_first[sctpst_nfirst++] = sid;
  }
  sctpst_bytes[sid] += (u32)(b.n - hdr);
}

/* Acknowledge all that was sent, n times, and count the bytes. */
static void sctpst_pump(usz n) {
  while (n--) {
    int idata = sctpb_a.s.idata;
    for (usz i = 0; i < sctpb_a.nout; i++) {
      u8 t;
      for (usz k = 0; sctpb_at(i, k, &t).p; k++) {
        if (t == (idata ? 64 : 0)) {
          sctpst_note(sctpb_at(i, k, &t), idata ? 16 : 12);
        }
      }
    }
    sctpb_clear(&sctpb_a);
    sctpb_a.s.cwnd = 1;
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_sack(sctpb_a.s.tx_tsn - 1, 1 << 20);
    sctpb_feed();
  }
}

/* a : b as 1 : want, within a tenth. */
static int sctpst_ratio(usz a, usz b, u32 want) {
  u32 x = sctpst_bytes[a] * want, y = sctpst_bytes[b];
  return x * 10 >= y * 9 && x * 9 <= y * 10;
}

/* RFC 8831 6.4: the weights of RFC 8832 8.2.2 (128, 256, 512, 1024) give a
 * share of the bytes each, message after message with DATA. */
static void test_sctpst_shares(void) {
  for (int idata = 0; idata < 2; idata++) {
    sctpst_up(idata);
    for (usz i = 0; i < 240; i++) {
      CHECK(sctpst_send(1, 128, 100) && sctpst_send(2, 256, 100));
      CHECK(sctpst_send(3, 512, 100) && sctpst_send(4, 1024, 100));
    }
    sctpst_pump(40);
    CHECK(sctpst_ratio(1, 2, 2) && sctpst_ratio(2, 3, 2));
    CHECK(sctpst_ratio(3, 4, 2));
  }
}

/* By bytes, not by messages: small ones are not outdone by large ones. */
static void test_sctpst_sizes(void) {
  sctpst_up(0);
  for (usz i = 0; i < 200; i++) {
    CHECK(sctpst_send(1, 0, 84));
  }
  for (usz i = 0; i < 20; i++) {
    CHECK(sctpst_send(2, 256, 1084)); /* 0 and 256 are the same */
  }
  sctpst_pump(16);
  /* headers count: 100 bytes on the wire, and 1100 */
  CHECK(sctpst_bytes[1] * 100 / 84 * 11 > sctpst_bytes[2] * 1100 / 1084 * 9);
  CHECK(sctpst_bytes[1] * 100 / 84 * 9 < sctpst_bytes[2] * 1100 / 1084 * 11);
}

/* RFC 8260 1, 3: with I-DATA a large message does not hold up the others;
 * with DATA its chunks must follow each other. */
static void test_sctpst_head_of_line(void) {
  for (int idata = 0; idata < 2; idata++) {
    sctpst_up(idata);
    CHECK(sctpst_send(1, 0, 60000) && sctpst_send(2, 0, 10));
    sctpst_pump(4);
    CHECK((sctpst_bytes[2] == 10) == idata);
    sctpst_pump(70);
    CHECK(sctpst_bytes[2] == 10 && sctpst_bytes[1] == 60000);
  }
}

/* A stream that was silent gets its share from now on, not what it did not
 * use before. */
static void test_sctpst_late_comer(void) {
  sctpst_up(1);
  CHECK(sctpst_send(1, 0, 60000));
  sctpst_pump(10);
  CHECK(sctpst_send(2, 0, 30000));
  sctpst_pump(1);
  sctpst_bytes[1] = 0; /* what went out before */
  sctpst_pump(10);
  CHECK(sctpst_ratio(1, 2, 1));
}

/* The order within a stream is that of the calls. */
static void test_sctpst_fifo(void) {
  sctpst_up(1);
  for (usz i = 0; i < 3; i++) {
    CHECK(sctpst_send(1, (u16)(1 << (4 * i)), 3000 + i));
  }
  sctpst_pump(20);
  CHECK(sctpst_bytes[1] == 9003 && sctpst_nfirst == 1);
  CHECK(sctp_stream_find(&sctpb_a.s, 1)->out == 3);
  CHECK(sctpb_a.s.tx_held == 0 && sctpb_a.s.tx_nfree == SCTP_TX_BLOCKS);
}

static int sctpst_send_life(u16 sid, u16 weight, usz n) {
  const sctp_sendopt o = {
      .sid      = sid,
      .ppid     = 51,
      .weight   = weight,
      .pr_kind  = SCTP_PR_TTL,
      .pr_value = 1000};
  return sctpb_send_opt(&o, n);
}

static int sctpst_send_ttl(u16 sid, usz n) {
  return sctpst_send_life(sid, 0, n);
}

/* RFC 3758 4.1 with RFC 8260 3: large messages with a lifetime are finished
 * one by one, or all would expire half sent. One of a single chunk and a
 * reliable one are not held up by them. */
static void test_sctpst_lifetime(void) {
  sctpst_up(1);
  CHECK(sctpst_send_ttl(1, 20000) && sctpst_send_ttl(2, 20000));
  CHECK(sctpst_send_ttl(3, 10) && sctpst_send(4, 0, 20000));
  sctpst_pump(6);
  CHECK(sctpst_bytes[3] == 10 && sctpst_bytes[2] == 0);
  CHECK(sctpst_ratio(1, 4, 1));
  while (sctpst_bytes[1] < 20000) {
    CHECK(sctpst_bytes[2] == 0);
    sctpst_pump(1);
  }
  sctpst_bytes[2] = sctpst_bytes[4] = 0; /* having waited gains it nothing */
  CHECK(sctpst_send(4, 0, 20000));
  sctpst_pump(12);
  CHECK(sctpst_ratio(2, 4, 1));
  sctpst_pump(60);
  CHECK(sctpb_a.s.tx_una == sctpb_a.s.tx_end && sctpst_bytes[2] > 17000);
}

/* RFC 3758 4.1: a message half sent holds up the other large ones with a
 * lifetime only as long as its own lasts, however seldom its stream has its
 * turn. */
static void test_sctpst_lifetime_over(void) {
  sctpst_up(1);
  CHECK(sctpst_send_life(1, 1, 20000));
  CHECK(sctpst_send(2, 1024, 60000));
  sctpst_pump(3);
  CHECK(sctpst_bytes[1] > 0 && sctpst_bytes[1] < 3000);
  CHECK(sctpst_send_life(3, 1024, 5000));
  sctpst_pump(10);
  CHECK(sctpst_bytes[3] == 0 && sctpst_send(2, 1024, 60000));
  sctpb_a.now += 999;
  CHECK(sctpst_send_life(3, 1024, 5000));
  sctpst_pump(6); /* the first of stream 1 and the first of 3 are over */
  sctpb_a.now += 1;
  sctpst_pump(14);
  CHECK(sctpst_bytes[3] == 5000 && sctpst_bytes[2] < 110000);
}

void test_sctp_sched(void) {
  test_sctpst_shares();
  test_sctpst_sizes();
  test_sctpst_head_of_line();
  test_sctpst_late_comer();
  test_sctpst_fifo();
  test_sctpst_lifetime();
  test_sctpst_lifetime_over();
}
