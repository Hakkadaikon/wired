#include "app/sctp_bench.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Partial reliability, RFC 3758 and RFC 7496 3.1, both directions. */

static sctpb_end sctppr_was;

static u32 sctppr_tsn(u32 i) { return sctpb_a.my_tsn + i; }

static int sctppr_send(u16 sid, u16 kind, u32 value, int un, usz n) {
  const sctp_sendopt o = {
      .sid       = sid,
      .ppid      = 53,
      .unordered = un,
      .pr_kind   = kind,
      .pr_value  = value};
  return sctpb_send_opt(&o, n);
}

static void sctppr_ack(u32 cum, u32 gap) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(3, 0);
  sctpb_u32(cum);
  sctpb_u32(1 << 20);
  sctpb_u16(gap != 0);
  sctpb_u16(0);
  if (gap) {
    sctpb_u32(gap);
  }
  sctpb_feed();
}

/* FORWARD TSN to A, with one stream unless sid is 0xffff. */
static void sctppr_fwd(u32 tsn, u16 sid, u16 ssn) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(192, 0xff); /* 3758-005 */
  sctpb_u32(tsn);
  if (sid != 0xffff) {
    sctpb_u16(sid);
    sctpb_u16(ssn);
  }
  sctpb_feed();
}

static void sctppr_put(u32 tsn, u16 sid, u16 ssn, u8 fl) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(tsn, sid, ssn, fl, 4);
  sctpb_feed();
}

/* FORWARD TSN to A with n entries, all for stream 5. */
static void sctppr_fwd_list(u32 tsn, u32 n) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(192, 0);
  sctpb_u32(tsn);
  for (u32 i = 0; i < n; i++) {
    sctpb_u32(0x00050000 + i);
  }
  sctpb_feed();
}

/* L-webrtc-0013: each entry of a FORWARD TSN is a walk over the streams and
 * what is held. Past so many steps in 100 ms it is as if the packet was
 * lost: the SACK shows the old point, and RFC 3758 3.5 C3 has the peer send
 * it again. One with a short list always gets through. */
static void test_sctppr_forward_tsn_flood(void) {
  u32 tsn = 1000, want;
  sctpb_up(0);
  for (u32 i = 0; i < 500; i++) { /* held: SSN 0 has not come */
    sctppr_put(2000 + 2 * i, 9, 1, 3);
  }
  sctpb_a.now += 100;
  for (u32 i = 0; i < 900; i++) {
    sctppr_fwd(tsn++, 5, (u16)i);
  }
  CHECK(sctpb_a.s.rx_cum == tsn - 1 && sctpb_a.s.rx_n == 500);
  sctpb_a.now += 100;
  for (u32 i = 0; i < 100 && sctpb_a.s.rx_cum == tsn - 1; i++) {
    sctppr_fwd_list(tsn++, 250);
  }
  want = tsn - 1; /* this one was refused */
  CHECK(sctpb_a.s.rx_cum == want - 1 && want - 1900 < 30);
  sctpb_clear(&sctpb_a);
  sctppr_fwd_list(want, 250);
  CHECK(sctpb_word(sctpb_sent(3), 0) == want - 1);
  sctpb_clear(&sctpb_a);
  sctpb_a.now += 100;
  sctppr_fwd_list(want, 250);
  CHECK(sctpb_word(sctpb_sent(3), 0) == want && !sctpb_a.downs);
}

/* The same refusal with nothing held and no packet before it still to be
 * acknowledged: the SACK does not wait for the delay of RFC 9260 6.2. */
static void test_sctppr_forward_tsn_refused_at_once(void) {
  sctpb_up(0);
  sctppr_put(1000, 9, 0, 3);
  sctpb_a.s.fwd_used = (sctp_quota){sctpb_a.now, SCTP_FWD_BURST};
  sctpb_clear(&sctpb_a);
  sctppr_fwd(1001, 5, 0);
  CHECK(sctpb_count(3) == 1 && sctpb_word(sctpb_sent(3), 0) == 1000);
}

/* 3758-006/010/012/013/015/016/020/032/033: no retransmission allowed:
 * the first timeout abandons the whole message, and FORWARD TSN names its
 * stream once. Congestion control reacts as ever. */
static void test_sctppr_no_retransmission(void) {
  sctpb_up(0);
  CHECK(sctppr_send(5, SCTP_PR_RTX, 0, 0, 3000));
  CHECK(sctppr_send(6, SCTP_PR_RTX, 0, 1, 10)); /* unordered: not named */
  sctpb_clear(&sctpb_a);
  sctpb_tick(1000);
  CHECK(sctpb_count(0) == 0 && sctpb_count(192) == 1);
  CHECK(sctpb_sent(192).n == 8);
  CHECK(sctpb_word(sctpb_sent(192), 0) == sctppr_tsn(3));
  CHECK(sctpb_word(sctpb_sent(192), 4) == 0x00050000);
  CHECK(sctpb_a.s.cwnd == 1120 && sctpb_a.s.flight == 0);
  CHECK(sctpb_a.s.tm[SCTP_T3] != 0);
  sctppr_ack(sctppr_tsn(3), 0);
  CHECK(sctpb_a.s.tx_una == sctpb_a.s.tx_end && !sctpb_a.s.tm[SCTP_T3]);
}

/* 3758-032: two retransmissions, then no more. */
static void test_sctppr_two_retransmissions(void) {
  sctpb_up(0);
  CHECK(sctppr_send(5, SCTP_PR_RTX, 2, 0, 10));
  sctpb_tick(1000 + 2000);
  CHECK(sctpb_count(0) == 3 && sctpb_count(192) == 0);
  sctpb_tick(4000);
  CHECK(sctpb_count(0) == 3 && sctpb_count(192) == 1);
}

/* An unanswered FORWARD TSN is repeated and counts (9260-169). */
static void test_sctppr_forward_tsn_repeated(void) {
  sctpb_up(0);
  CHECK(sctppr_send(5, SCTP_PR_RTX, 0, 0, 10));
  for (u32 i = 0; i < 11; i++) {
    CHECK(sctpb_a.downs == 0);
    sctpb_a.now = sctpb_a.s.tm[SCTP_T3];
    sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  }
  CHECK(sctpb_count(192) == 10 && sctpb_a.downs == 1);
}

/* 3758-029: a message that expired before its first transmission uses no
 * TSN and no SSN. */
static void test_sctppr_expired_unsent(void) {
  sctpb_up(0);
  CHECK(sctpb_send(0, 6000)); /* fills the window */
  CHECK(sctppr_send(5, SCTP_PR_TTL, 100, 0, 2000));
  CHECK(sctppr_send(5, SCTP_PR_NONE, 0, 0, 7));
  sctpb_tick(150);
  sctpb_clear(&sctpb_a);
  sctppr_ack(sctppr_tsn(3), 0);
  CHECK(sctpb_count(192) == 0);
  CHECK(sctpb_count(0) == 3);
  CHECK(sctpb_a.s.tx_tsn == sctppr_tsn(7));
  CHECK(sctpb_a.out[sctpb_a.nout - 1][0] == 0x13);
  {
    u8         t;
    wired_span d = sctpb_at(sctpb_a.nout - 1, 1, &t);
    d            = d.p ? d : sctpb_at(sctpb_a.nout - 1, 0, &t);
    CHECK(sctpb_word(d, 0) == sctppr_tsn(6) && sctpb_word(d, 4) == 0x00050000);
  }
}

/* 3758-030/031: lost before its time is up: sent again; after: dropped. */
static void test_sctppr_ttl(void) {
  sctpb_up(0);
  CHECK(sctppr_send(5, SCTP_PR_TTL, 1500, 0, 10));
  sctpb_tick(1000);
  CHECK(sctpb_count(0) == 2);
  sctpb_tick(2000);
  CHECK(sctpb_count(0) == 2 && sctpb_count(192) == 1);
}

/* A message abandoned half sent: the rest never goes out, but one chunk
 * of it takes a TSN, so that the peer drops what it has (also when all of
 * that was acknowledged); the next one of the stream has the next SSN. */
static void test_sctppr_half_sent(void) {
  sctpb_up(0);
  CHECK(sctppr_send(5, SCTP_PR_TTL, 500, 0, 20000));
  CHECK(sctppr_send(5, SCTP_PR_NONE, 0, 0, 7));
  sctpb_clear(&sctpb_a);
  sctpb_tick(1000);
  CHECK(sctpb_word(sctpb_sent(192), 0) == sctppr_tsn(4));
  CHECK(sctpb_word(sctpb_sent(192), 4) == 0x00050000);
  CHECK(sctpb_count(0) == 1);
  CHECK(sctpb_word(sctpb_sent(0), 0) == sctppr_tsn(5));
  CHECK(sctpb_word(sctpb_sent(0), 4) == 0x00050001);
  sctpb_up_ext(0, 1, 1500, SCTPB_PEER_TSN); /* room for one chunk */
  CHECK(sctppr_send(5, SCTP_PR_TTL, 500, 0, 3000));
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_sack(sctppr_tsn(0), 0);
  sctpb_feed();
  sctpb_clear(&sctpb_a);
  sctpb_tick(3000);
  CHECK(sctpb_count(0) == 0 && sctpb_count(192) >= 1);
  CHECK(sctpb_word(sctpb_sent(192), 0) == sctppr_tsn(1));
}

/* 3758-002/003/028: a peer without the extension. */
static void test_sctppr_not_supported(void) {
  sctpb_up_ext(0, 0, 1 << 20, SCTPB_PEER_TSN);
  CHECK(sctppr_send(5, SCTP_PR_RTX, 0, 0, 10));
  sctpb_tick(1000);
  CHECK(sctpb_count(192) == 0 && sctpb_count(0) == 2);
  sctpb_clear(&sctpb_a);
  sctppr_fwd(1005, 1, 1);
  CHECK(sctpb_a.s.rx_cum == 999);
  CHECK(be_get_be16(sctpb_sent(9).p) == 6);
}

/* 3758-014: more streams than one packet names: the point is lowered, and
 * the rest follows once that is acknowledged. */
static void test_sctppr_many_streams(void) {
  u32 a;
  sctpb_up(0);
  sctpb_a.s.cwnd = 1 << 20;
  for (u16 i = 0; i < 255; i++) {
    sctpb_a.nout = 0;
    CHECK(sctppr_send(i, SCTP_PR_RTX, 0, 0, 1));
  }
  sctpb_clear(&sctpb_a);
  sctpb_tick(1000);
  CHECK(sctpb_sent(192).n == 4 + 4 * 255);
  /* with other chunks in the way: some only */
  sctpb_up(0);
  sctpb_a.s.cwnd = 1 << 20;
  for (u16 i = 0; i < 255; i++) {
    sctpb_a.nout = 0;
    CHECK(sctppr_send(i, SCTP_PR_RTX, 0, 0, 1));
  }
  sctpb_tick(990);
  sctpb_clear(&sctpb_a);
  sctpb_a.now += 10;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(4, 0);
  sctpb_u32(0x00010000 | 404);
  sctpb_fill(7, 400);
  sctpb_sack(sctppr_tsn(0) - 1, 1 << 20);
  sctpb_feed();
  sctp_tick(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  a = sctpb_word(sctpb_sent(192), 0);
  CHECK(a == sctppr_tsn(254) && sctpb_a.nout <= 2);
}

/* 3758-017: FORWARD TSN in front of DATA. */
static void test_sctppr_bundled(void) {
  u8 t;
  sctpb_up(0);
  CHECK(sctppr_send(5, SCTP_PR_RTX, 0, 0, 10) && sctpb_send(6, 20));
  sctpb_clear(&sctpb_a);
  sctpb_tick(1000);
  (void)sctpb_at(0, 0, &t);
  CHECK(sctpb_a.nout == 1 && t == 192);
  (void)sctpb_at(0, 1, &t);
  CHECK(t == 0);
}

/* 3758-021/022/024/025/027: skipped TSNs count as received, what waited
 * for them goes up in order, and late ones are duplicates. */
static void test_sctppr_receive_skip(void) {
  sctpb_up(0);
  sctppr_put(1002, 1, 1, 3);
  sctppr_put(1003, 1, 2, 3);
  sctppr_put(1006, 1, 4, 3);
  sctpb_clear(&sctpb_a);
  sctppr_fwd(1001, 1, 0);
  CHECK(sctpb_a.nmsg == 2 && sctpb_a.s.rx_cum == 1003);
  CHECK(sctpb_count(3) == 1 && sctpb_word(sctpb_sent(3), 12) == 0x00030003);
  sctpb_clear(&sctpb_a);
  sctppr_fwd(1005, 1, 3);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.s.rx_cum == 1006);
  sctpb_clear(&sctpb_a);
  sctppr_put(1001, 1, 0, 3);
  CHECK(sctpb_a.nmsg == 0 && sctpb_word(sctpb_sent(3), 8) == 1);
  CHECK(sctpb_word(sctpb_sent(3), 12) == 1001);
}

/* SSNs up to the named one go up even with holes among them. */
static void test_sctppr_receive_holes(void) {
  sctpb_up(0);
  sctppr_put(1001, 1, 1, 3);
  sctppr_put(1003, 1, 3, 3);
  CHECK(sctpb_a.nmsg == 0);
  sctppr_fwd(1002, 1, 2);
  CHECK(sctpb_a.nmsg == 2 && sctpb_a.msg[1].head[0] == (u8)1003);
}

/* 3758-023. */
static void test_sctppr_old_forward_tsn(void) {
  sctpb_up(0);
  sctppr_put(1000, 1, 0, 3);
  sctpb_clear(&sctpb_a);
  sctppr_fwd(1000, 1, 9);
  CHECK(sctpb_a.s.rx_cum == 1000 && sctpb_count(3) == 1);
  sctppr_put(1001, 1, 1, 3);
  CHECK(sctpb_a.nmsg == 1);
}

/* 3758-026, CVE-2023-53372: partial messages that lost a part go, ordered
 * or not; others stay. */
static void test_sctppr_purges_partial(void) {
  sctpb_up(0);
  sctppr_put(1000, 1, 0, 2 | 4); /* begins, 1001 missing */
  sctppr_put(1002, 1, 0, 1 | 4);
  sctppr_put(1004, 2, 0, 2); /* begins, goes on past the skip */
  sctppr_put(1005, 2, 0, 0);
  CHECK(sctpb_a.s.rx_n == 4);
  sctppr_fwd(1003, 0xffff, 0);
  CHECK(sctpb_a.nmsg == 0 && sctpb_a.s.rx_n == 2);
  CHECK(sctpb_a.s.rx_cum == 1005);
  sctppr_put(1006, 2, 0, 1);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].sid == 2);
}

/* GHSA-rq7g-r9qr-rwpq: no sender skips more TSNs than the window has
 * bytes; a leap further ends the association. */
static void test_sctppr_forward_tsn_leap(void) {
  sctpb_up(0);
  sctppr_put(1001, 1, 1, 3);
  sctppr_fwd(999 + (1u << 18), 1, 0);
  CHECK(sctpb_a.s.rx_cum == 999 + (1u << 18) && sctpb_a.nmsg == 1);
  CHECK(sctpb_a.s.rx_n == 0 && sctpb_a.downs == 0);
  sctpb_clear(&sctpb_a);
  sctppr_fwd(1000 + (2u << 18), 1, 1);
  CHECK(sctpb_a.nmsg == 0 && sctpb_count(6) == 1);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_ERROR);
  sctpb_up(0);
  sctppr_fwd(999u + 0x7fffffff, 1, 0);
  CHECK(sctpb_a.downs == 1);
}

/* L-webrtc-0012: a message whose turn never comes is held while FORWARD
 * TSNs carry the cumulative TSN on. Before serial numbers can take it for
 * a new one the association ends: a queue out of order joins fragments
 * into a message past SCTP_MSG_MAX. */
static void test_sctppr_held_message_ages(void) {
  u32 tsn = 1001;
  sctpb_up(0);
  sctppr_put(tsn, 1, 5, 3);
  sctppr_fwd(tsn, 0xffff, 0);
  while (!sctpb_a.downs && tsn - 1001 < 0x7fffffff - (200u << 18)) {
    sctpb_clear(&sctpb_a);
    sctpb_pkt(sctpb_a.my_tag);
    for (usz i = 0; i < 200; i++) {
      sctpb_chunk(192, 0);
      sctpb_u32(tsn += 1u << 18);
    }
    sctpb_feed();
  }
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_ERROR);
  CHECK(tsn - 1001 >= 1u << 30 && sctpb_a.nmsg == 0);
}

/* CVE-2026-143082/143084: a list that ends mid-entry, streams that do not
 * exist. */
static void test_sctppr_hostile_forward_tsn(void) {
  sctpb_up(0);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(192, 0);
  sctpb_u32(1000);
  sctpb_u16(1);
  sctpb_feed();
  CHECK(sctpb_a.s.rx_cum == 1000 && sctpb_a.s.nstrm == 0);
  sctppr_fwd(1001, 65535, 7);
  CHECK(sctpb_a.s.rx_cum == 1001);
  sctppr_was = sctpb_a;
  sctppr_fwd(1001 + 0x80000000u, 1, 0); /* behind, not ahead */
  CHECK(sctpb_a.s.rx_cum == sctppr_was.s.rx_cum);
}

/* RFC 3758 3.5 A3: the message as a whole, also the chunks before the one
 * that gave the reason; not what other streams sent in between. */
static void test_sctppr_abandons_from_the_start(void) {
  sctpb_up(0);
  CHECK(sctppr_send(6, SCTP_PR_NONE, 0, 0, 10));
  CHECK(sctppr_send(5, SCTP_PR_RTX, 3, 0, 2500)); /* three chunks */
  CHECK(sctpb_a.s.tx_nxt - sctpb_a.s.tx_una == 4);
  sctp_tx_abandon(&sctpb_a.s, sctpb_a.s.tx_una + 2);
  CHECK(sctp_tx_at(&sctpb_a.s, sctpb_a.s.tx_una)->st == SCTP_TX_FLIGHT);
  for (u32 i = 1; i < 4; i++) {
    CHECK(
        sctp_tx_at(&sctpb_a.s, sctpb_a.s.tx_una + i)->st == SCTP_TX_ABANDONED);
  }
}

/* RFC 3758 3.6: an entry for a stream there is no room to track, and one
 * for messages that were delivered long ago. */
static void test_sctppr_skip_of_no_use(void) {
  u32 tsn = 1000;
  sctpb_up(0);
  for (u16 sid = 0; sid < SCTP_STREAMS; sid++) {
    sctppr_put(tsn++, sid, 0, 3);
  }
  CHECK(sctpb_a.nmsg == SCTP_STREAMS);
  sctppr_fwd(tsn++, 999, 0);
  CHECK(sctpb_a.s.rx_cum == tsn - 1 && !sctpb_a.downs);
  sctppr_put(tsn++, 1, 1, 3);
  sctppr_put(tsn++, 1, 2, 3);
  sctpb_clear(&sctpb_a);
  sctppr_fwd(tsn++, 1, 0);
  CHECK(sctp_stream_find(&sctpb_a.s, 1)->in == 3);
  sctppr_put(tsn++, 1, 3, 3);
  CHECK(sctpb_a.nmsg == 1);
}

void test_sctp_pr(void) {
  test_sctppr_no_retransmission();
  test_sctppr_two_retransmissions();
  test_sctppr_forward_tsn_repeated();
  test_sctppr_expired_unsent();
  test_sctppr_ttl();
  test_sctppr_half_sent();
  test_sctppr_not_supported();
  test_sctppr_many_streams();
  test_sctppr_bundled();
  test_sctppr_receive_skip();
  test_sctppr_receive_holes();
  test_sctppr_old_forward_tsn();
  test_sctppr_purges_partial();
  test_sctppr_forward_tsn_leap();
  test_sctppr_held_message_ages();
  test_sctppr_hostile_forward_tsn();
  test_sctppr_abandons_from_the_start();
  test_sctppr_skip_of_no_use();
  test_sctppr_forward_tsn_flood();
  test_sctppr_forward_tsn_refused_at_once();
}
