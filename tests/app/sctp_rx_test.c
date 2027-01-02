#include "app/sctp_bench.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* DATA in and SACK out: RFC 9260 3.2, 3.3.1, 3.3.4, 6.2, 6.5 to 6.10. */

#define SCTPRT_ONE 3 /* B and E */

static sctpb_end sctprt_was;

/* One packet with one DATA chunk. */
static void sctprt_put(u32 tsn, u16 sid, u16 ssn, u8 fl, usz n) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(tsn, sid, ssn, fl, n);
  sctpb_feed();
}

/* Gap block i of the SACK. */
static u32 sctprt_gap(usz i) { return sctpb_word(sctpb_sent(3), 12 + 4 * i); }

static void sctprt_up(void) { sctpb_up(0); }

/* 9260-023/044/045/070/116/120: the first DATA is acknowledged at once,
 * then every second packet or after 200 ms, or when asked. */
static void test_sctprt_delayed_ack(void) {
  sctprt_up();
  sctprt_put(1000, 3, 0, SCTPRT_ONE, 5);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].sid == 3);
  CHECK(sctpb_a.msg[0].ppid == 53 && sctpb_a.msg[0].n == 5);
  CHECK(sctpb_count(3) == 1 && sctpb_word(sctpb_sent(3), 0) == 1000);
  CHECK(sctpb_word(sctpb_sent(3), 4) == SCTP_RWND);
  CHECK(sctpb_word(sctpb_sent(3), 8) == 0);
  sctpb_clear(&sctpb_a);
  sctprt_put(1001, 3, 1, SCTPRT_ONE, 5);
  sctpb_tick(190);
  CHECK(sctpb_a.nout == 0);
  sctpb_tick(10);
  CHECK(sctpb_count(3) == 1);
  sctpb_clear(&sctpb_a);
  sctprt_put(1002, 3, 2, SCTPRT_ONE, 5);
  CHECK(sctpb_a.nout == 0);
  sctprt_put(1003, 3, 3, SCTPRT_ONE, 5);
  CHECK(sctpb_count(3) == 1 && sctpb_word(sctpb_sent(3), 0) == 1003);
  sctpb_clear(&sctpb_a);
  sctprt_put(1004, 3, 4, SCTPRT_ONE | 8, 5);
  CHECK(sctpb_count(3) == 1);
}

/* 9260-046/119/142/143/144: gaps are reported at once and block only
 * their own stream. */
static void test_sctprt_order_and_gaps(void) {
  sctprt_up();
  sctprt_put(1000, 1, 0, SCTPRT_ONE, 4);
  sctpb_clear(&sctpb_a);
  sctprt_put(1002, 1, 2, SCTPRT_ONE, 4); /* stream 1 waits for SSN 1 */
  CHECK(sctpb_a.nmsg == 0 && sctpb_count(3) == 1);
  CHECK(sctprt_gap(0) == 0x00020002);
  sctpb_clear(&sctpb_a);
  sctprt_put(1003, 2, 0, SCTPRT_ONE, 4); /* stream 2 does not */
  CHECK(sctpb_a.nmsg == 1 && sctprt_gap(0) == 0x00020003);
  sctpb_clear(&sctpb_a);
  sctprt_put(1006, 2, 2, SCTPRT_ONE, 4);
  CHECK(sctpb_word(sctpb_sent(3), 8) == 0x00020000);
  CHECK(sctprt_gap(0) == 0x00020003 && sctprt_gap(1) == 0x00060006);
  sctpb_clear(&sctpb_a);
  sctprt_put(1001, 1, 1, SCTPRT_ONE, 4);
  CHECK(sctpb_a.nmsg == 2 && sctpb_word(sctpb_sent(3), 0) == 1003);
  CHECK(
      sctpb_a.msg[0].head[0] == (u8)1001 && sctpb_a.msg[1].head[0] == (u8)1002);
}

/* 9260-025: unordered messages pass, whatever their SSN. */
static void test_sctprt_unordered(void) {
  sctprt_up();
  sctprt_put(1003, 1, 9, SCTPRT_ONE | 4, 4);
  sctprt_put(1001, 1, 7, SCTPRT_ONE | 4, 4);
  CHECK(sctpb_a.nmsg == 2);
  sctprt_put(1000, 1, 0, SCTPRT_ONE, 4);
  CHECK(sctpb_a.nmsg == 3);
}

/* 9260-102/148: three fragments in every order. */
static void test_sctprt_reassembly(void) {
  static const u8 order[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                                 {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
  static const u8 fl[3]       = {2, 0, 1};
  for (usz i = 0; i < 6; i++) {
    for (u8 un = 0; un < 2; un++) {
      sctprt_up();
      for (usz k = 0; k < 3; k++) {
        u32 f = order[i][k];
        CHECK(sctpb_a.nmsg == 0);
        sctprt_put(1000 + f, 1, 0, (u8)(fl[f] | un * 4), 300 + f);
      }
      CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].n == 903);
      CHECK(sctpb_a.s.rx_nfree == SCTP_RX_BLOCKS);
    }
  }
}

/* Fragments that do not belong together are not joined. */
static void test_sctprt_mixed_fragments(void) {
  sctprt_up();
  sctprt_put(1000, 1, 0, 2, 4);
  sctprt_put(1001, 2, 0, 1, 4); /* another stream */
  CHECK(sctpb_a.nmsg == 0);
  sctprt_up();
  sctprt_put(1000, 1, 0, 2, 4);
  sctprt_put(1001, 1, 0, 1 | 4, 4); /* unordered */
  CHECK(sctpb_a.nmsg == 0);
  sctprt_up();
  sctprt_put(1000, 1, 0, 2, 4);
  sctprt_put(1002, 1, 0, 1, 4); /* a gap */
  CHECK(sctpb_a.nmsg == 0);
}

/* 9260-001/002: TSNs and SSNs wrap. */
static void test_sctprt_wrap(void) {
  sctpb_up_ext(0, 1, 1 << 20, 0xfffffffe);
  for (u32 i = 0; i < 4; i++) {
    sctprt_put(0xfffffffe + i, 1, (u16)i, SCTPRT_ONE, 4);
  }
  CHECK(sctpb_a.nmsg == 4);
  CHECK(sctpb_a.s.rx_cum == 1);
  sctprt_up();
  for (u32 i = 0; i < 65538; i++) {
    sctpb_a.nout = 0;
    sctpb_a.nmsg = 0;
    sctprt_put(1000 + i, 1, (u16)i, SCTPRT_ONE, 1);
    if (sctpb_a.nmsg != 1) {
      break;
    }
  }
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.s.rx_cum == 1000 + 65537);
}

/* 9260-047/121: duplicates are reported once, at once, and change
 * nothing else. */
static void test_sctprt_duplicates(void) {
  sctprt_up();
  sctprt_put(1000, 1, 0, SCTPRT_ONE, 4);
  sctprt_put(1002, 1, 2, SCTPRT_ONE, 4);
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, SCTPRT_ONE, 4);
  sctpb_data(1002, 1, 2, SCTPRT_ONE, 4);
  sctpb_data(900, 1, 2, SCTPRT_ONE, 4);
  sctpb_feed();
  CHECK(sctpb_a.nmsg == 0 && sctpb_count(3) == 1);
  CHECK(sctpb_word(sctpb_sent(3), 8) == 0x00010003);
  CHECK(sctpb_word(sctpb_sent(3), 16) == 1000);
  CHECK(sctpb_word(sctpb_sent(3), 20) == 1002);
  sctpb_clear(&sctpb_a);
  sctprt_put(1001, 1, 1, SCTPRT_ONE, 4);
  sctpb_tick(200);
  CHECK(sctpb_a.nmsg == 2 && sctpb_word(sctpb_sent(3), 8) == 0);
  /* more duplicates than a packet or our list holds */
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  for (usz i = 0; i < 50; i++) {
    sctpb_data(1000, 1, 0, SCTPRT_ONE, 1);
  }
  sctpb_feed();
  CHECK(sctpb_a.nout == 1 && sctpb_word(sctpb_sent(3), 8) == 16);
}

/* 9260-140: a stream past what the peer said it opens. */
static void test_sctprt_bad_stream(void) {
  sctprt_up();
  sctprt_put(1000, 65535, 0, SCTPRT_ONE, 4);
  CHECK(sctpb_a.nmsg == 0 && sctpb_word(sctpb_sent(3), 0) == 1000);
  CHECK(sctpb_word(sctpb_sent(9), 0) == 0x00010008);
  CHECK(sctpb_word(sctpb_sent(9), 4) == 0xffff0000);
}

/* More ordered streams than we track: refused like a bad one, without
 * harm to the others (CVE-2026-99165). */
static void sctprt_fill(void) {
  sctprt_up();
  sctprt_put(4598, 3, 1, SCTPRT_ONE, 1); /* SSN 0 has not come */
  for (u32 i = 0; i < SCTP_RX_BLOCKS - 1; i++) {
    sctprt_put(3000 + 2 * i, 3, 1, SCTPRT_ONE, 1);
  }
  CHECK(sctpb_a.s.rx_n == SCTP_RX_BLOCKS && sctpb_a.s.rx_nfree == 0);
}

/* L-webrtc-0027: with the store full a chunk that goes before others takes
 * the place of the last, which takes a walk over the store. So many of them
 * in 100 ms; the next is dropped, as 6.2 allows, and the SACK says so. */
static void test_sctprt_evictions_bounded(void) {
  u32 tsn = 2998;
  sctprt_fill();
  for (; tsn > 1000 && sctp_rx_has(&sctpb_a.s, tsn + 2); tsn -= 2) {
    sctprt_put(tsn, 3, 1, SCTPRT_ONE, 1);
  }
  CHECK((2998 - tsn) / 2 == SCTP_EVICT_BURST + 1);
  tsn += 2; /* the one that was refused */
  CHECK(sctpb_a.s.rx_n == SCTP_RX_BLOCKS && !sctpb_a.downs);
  sctpb_clear(&sctpb_a);
  sctprt_put(tsn, 3, 1, SCTPRT_ONE, 1);
  CHECK(sctpb_count(3) == 1 && sctprt_gap(0) >> 16 == tsn + 2 - 999);
  sctpb_a.now += 100;
  sctprt_put(tsn, 3, 1, SCTPRT_ONE, 1);
  CHECK(sctp_rx_has(&sctpb_a.s, tsn));
}

/* Chunks past all that is held have no place to take: they cost nothing, and
 * leave the limit to the late one that lets the rest go. */
static void test_sctprt_eviction_left_for_late(void) {
  sctprt_fill();
  for (u32 i = 0; i < 2 * SCTP_EVICT_BURST; i++) {
    sctprt_put(4700 + i % 100, 3, 1, SCTPRT_ONE, 1);
  }
  sctprt_put(1000, 3, 0, SCTPRT_ONE, 1);
  CHECK(sctpb_a.s.rx_cum == 1000);
}

static void test_sctprt_stream_table_full(void) {
  sctprt_up();
  for (u32 i = 0; i <= SCTP_STREAMS; i++) {
    sctpb_clear(&sctpb_a);
    sctprt_put(1000 + i, (u16)(2 * i), 0, SCTPRT_ONE, 4);
    CHECK(sctpb_a.nmsg == (i < SCTP_STREAMS));
  }
  CHECK(sctpb_count(9) == 1);
  sctprt_put(1001 + SCTP_STREAMS, 2, 1, SCTPRT_ONE, 4);
  CHECK(sctpb_a.nmsg == 1);
}

/* 9260-024/124: DATA without data ends the association. */
static void test_sctprt_no_user_data(void) {
  sctprt_up();
  sctprt_put(1000, 1, 0, SCTPRT_ONE, 0);
  CHECK(sctpb_a.downs == 1 && sctpb_a.why == SCTP_DOWN_ERROR);
  CHECK(sctpb_word(sctpb_sent(6), 0) == 0x00090008);
  CHECK(sctpb_word(sctpb_sent(6), 4) == 1000);
}

/* 9260-021/022, CVE-2026-149956, CVE-2021-3655: a chunk length under 4,
 * under what the type needs, or past the packet. */
static void test_sctprt_chunk_lengths(void) {
  static const u8 type[] = {0, 2, 3, 7, 130, 192, 200};
  sctprt_up();
  for (usz t = 0; t < sizeof type; t++) {
    for (u16 n = 0; n < 4; n++) {
      sctprt_was = sctpb_a;
      sctpb_pkt(sctpb_a.my_tag);
      sctpb_chunk(type[t], 0);
      sctpb_fill(1, 20);
      sctpb_len(n);
      sctpb_feed();
      CHECK(sctpb_same(&sctpb_a, &sctprt_was));
    }
  }
  sctprt_was = sctpb_a;
  sctpb_pkt(sctpb_a.my_tag); /* DATA header cut */
  sctpb_chunk(0, SCTPRT_ONE);
  sctpb_fill(1, 11);
  sctpb_feed();
  sctpb_pkt(sctpb_a.my_tag); /* SACK, SHUTDOWN, FORWARD TSN cut */
  sctpb_chunk(3, 0);
  sctpb_fill(1, 11);
  sctpb_chunk(7, 0);
  sctpb_fill(1, 3);
  sctpb_chunk(192, 0);
  sctpb_fill(1, 3);
  sctpb_feed();
  sctpb_pkt(sctpb_a.my_tag); /* past the packet */
  sctpb_data(1000, 1, 0, SCTPRT_ONE, 8);
  sctpb_len(16 + 9);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctprt_was));
}

/* 9260-008/009/010: padding is ours to ignore, and may be missing at the
 * end. */
static void test_sctprt_padding(void) {
  wired_span p;
  sctprt_up();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, SCTPRT_ONE, 5);
  p                   = sctpb_done();
  ((u8*)p.p)[p.n - 1] = 0xff;
  p                   = sctpb_done();
  sctp_on_packet(&sctpb_a.s, sctpb_a.now, p, &sctpb_ioa);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].n == 5);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1001, 1, 1, SCTPRT_ONE, 5);
  {
    u8  b[64];
    u32 crc;
    usz n = sctpb_done().n - 3;
    bytes_memcpy(b, sctpb_done().p, n);
    crc = sctpb_crc(wired_span_of(b, n));
    for (usz i = 0; i < 4; i++) {
      b[8 + i] = (u8)(crc >> (8 * i));
    }
    sctp_on_packet(&sctpb_a.s, sctpb_a.now, wired_span_of(b, n), &sctpb_ioa);
  }
  CHECK(sctpb_a.nmsg == 2 && sctpb_a.msg[1].n == 5);
}

/* 9260-011/012/013/014: unknown chunks by their two high bits. */
static void test_sctprt_unknown_chunks(void) {
  static const u8 type[4] = {0x3f, 0x7f, 0xbf, 0xff};
  for (usz i = 0; i < 4; i++) {
    sctprt_up();
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_chunk(type[i], 0x55);
    sctpb_fill(0xee, 5);
    sctpb_data(1000, 1, 0, SCTPRT_ONE, 4);
    sctpb_feed();
    CHECK(sctpb_a.nmsg == (i >= 2));
    CHECK(sctpb_count(9) == i % 2);
    if (i % 2) {
      CHECK(sctpb_word(sctpb_sent(9), 0) == (0x00060000u | (4 + 9)));
      CHECK(sctpb_sent(9).p[4] == type[i] && sctpb_sent(9).p[7] == 9);
    }
  }
}

/* 9260-194, CVE-2026-102840: many reports, one packet. */
static void test_sctprt_many_unknown_chunks(void) {
  sctprt_up();
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, SCTPRT_ONE, 4);
  for (usz i = 0; i < 250; i++) {
    sctpb_chunk(0xff, 0);
  }
  sctpb_feed();
  CHECK(sctpb_a.nout == 1 && sctpb_count(3) == 1 && sctpb_count(9) > 50);
}

/* 9260-174, CVE-2021-3772: another tag is another association's. */
static void test_sctprt_wrong_tag(void) {
  sctprt_up();
  sctprt_was = sctpb_a;
  for (u32 bit = 0; bit < 32; bit++) {
    sctpb_pkt(sctpb_a.my_tag ^ 1u << bit);
    sctpb_data(1000, 1, 0, SCTPRT_ONE, 4);
    sctpb_feed();
  }
  CHECK(sctpb_same(&sctpb_a, &sctprt_was));
}

/* 9260-114/121: a TSN farther than we track is not taken. */
static void test_sctprt_far_tsn(void) {
  sctprt_up();
  sctprt_put(1000 + SCTP_RX_TSNS, 1, 0, SCTPRT_ONE, 4);
  CHECK(sctpb_count(3) == 1 && sctpb_word(sctpb_sent(3), 8) == 0);
  sctpb_clear(&sctpb_a);
  sctprt_put(999 + SCTP_RX_TSNS, 1, 0, SCTPRT_ONE, 4);
  CHECK(sctpb_word(sctpb_sent(3), 8) == 0x00010000);
  CHECK(sctprt_gap(0) == (SCTP_RX_TSNS << 16 | SCTP_RX_TSNS));
}

/* 9260-115/122/123, GHSA-m5r3-97r2-x297: the window closes as the store
 * fills, and holds; what fills the gap still gets in. */
static void test_sctprt_window_enforced(void) {
  u32 tsn = 1001, w = 0;
  sctprt_up();
  for (; tsn < 1400; tsn++) {
    sctpb_clear(&sctpb_a);
    sctprt_put(tsn, 1, (u16)(tsn - 1000), SCTPRT_ONE, 1100);
    w = sctpb_word(sctpb_sent(3), 4);
    if (w == 0) {
      break;
    }
  }
  CHECK(w == 0 && tsn == 1159); /* 5 blocks each, 5 left */
  sctpb_clear(&sctpb_a);
  sctprt_put(tsn + 1, 1, (u16)(tsn - 999), SCTPRT_ONE, 1100);
  CHECK(sctpb_a.s.rx_hi == tsn); /* dropped, 9260-115 */
  CHECK(sctprt_gap(0) == (2u << 16 | 160));
  sctpb_clear(&sctpb_a);
  sctprt_put(1000, 1, 0, SCTPRT_ONE, 1100);
  CHECK(sctpb_a.nmsg == 160);
  CHECK(sctpb_word(sctpb_sent(3), 0) == tsn);
  CHECK(sctpb_word(sctpb_sent(3), 4) == SCTP_RWND);
  CHECK(sctpb_a.s.rx_nfree == SCTP_RX_BLOCKS && sctpb_a.s.rx_n == 0);
}

/* CVE-2026-59902, CVE-2019-3874: one-byte chunks run into the same store,
 * not into something without a limit. */
static void test_sctprt_tiny_chunks(void) {
  sctprt_up();
  for (u32 i = 0; i < 30; i++) {
    sctpb_pkt(sctpb_a.my_tag);
    for (u32 k = 0; k < 50; k++) {
      sctpb_data(1001 + 50 * i + k, 1, 1, 0, 1);
    }
    sctpb_feed();
  }
  CHECK(sctpb_a.s.rx_n == SCTP_RX_BLOCKS && sctpb_a.s.rx_nfree == 0);
  CHECK(sctpb_a.s.rx_hi == 1000 + SCTP_RX_BLOCKS && sctpb_a.downs == 0);
}

/* 9260-123: with no room left the gap's chunk takes the place of the
 * highest, which the next SACK no longer claims. */
static void test_sctprt_renege(void) {
  sctprt_up();
  for (u32 i = 0; i < 158; i++) {
    sctprt_put(1002 + i, 1, (u16)(i + 2), SCTPRT_ONE, 1100);
  }
  sctprt_put(1160, 1, 160, SCTPRT_ONE, 1100);
  CHECK(sctpb_a.s.rx_nfree == 5 && sctpb_a.s.rx_hi == 1160);
  sctprt_put(1001, 1, 1, SCTPRT_ONE, 600);
  sctpb_clear(&sctpb_a);
  sctprt_put(1000, 1, 0, 2, 1100);
  sctpb_tick(200);
  CHECK(sctpb_word(sctpb_sent(3), 8) == 0);
  CHECK(sctpb_word(sctpb_sent(3), 0) == 1159 && sctpb_a.s.rx_hi == 1159);
}

/* Chunks that each begin the same message, and none that goes on with it or
 * ends it, fill the store; the peer then meets a closed window. */
static void test_sctprt_store_stuck(void) {
  sctprt_up();
  for (u32 i = 0; i < 900; i++) {
    sctpb_clear(&sctpb_a);
    sctprt_put(1000 + i, 1, 0, 2, 1);
  }
  CHECK(sctpb_a.downs == 0 && sctpb_a.s.rx_n <= SCTP_RX_BLOCKS);
  CHECK(sctpb_a.nout == 1 && sctpb_word(sctpb_sent(3), 4) == 0);
}

/* 8831-024/026: 64 KiB is taken, a byte more is not. */
static void test_sctprt_largest_message(void) {
  for (usz over = 0; over < 2; over++) {
    u32 tsn  = 1000;
    usz left = SCTP_MSG_MAX + over;
    sctprt_up();
    while (left && !sctpb_a.downs) {
      usz n = left < 1024 ? left : 1024;
      left -= n;
      sctpb_a.nout = 0;
      sctprt_put(tsn, 1, 0, (u8)((tsn == 1000 ? 2 : 0) | (left ? 0 : 1)), n);
      tsn++;
    }
    CHECK(sctpb_a.nmsg == !over && sctpb_a.downs == (int)over);
    CHECK(over || sctpb_a.msg[0].n == SCTP_MSG_MAX);
    CHECK(!over || be_get_be16(sctpb_sent(6).p) == 13);
  }
}

/* 9260-101/193: DATA, SACK and SHUTDOWN before the association stands. */
static void test_sctprt_not_established(void) {
  sctpb_init(&sctpb_a, 0);
  sctp_connect(&sctpb_a.s, sctpb_a.now, &sctpb_ioa);
  sctpb_a.my_tag = sctpb_word(sctpb_sent(1), 0);
  sctprt_was     = sctpb_a;
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_data(1000, 1, 0, SCTPRT_ONE, 4);
  sctpb_sack(sctpb_word(sctpb_sent(1), 12), 1000);
  sctpb_chunk(7, 0);
  sctpb_u32(0);
  sctpb_feed();
  CHECK(sctpb_same(&sctpb_a, &sctprt_was));
}

/* 9260-117/110: SACK rides with DATA instead of waiting. */
static void test_sctprt_sack_bundled(void) {
  u8 t;
  sctprt_up();
  sctprt_put(1000, 1, 0, SCTPRT_ONE, 4);
  sctprt_put(1001, 1, 1, SCTPRT_ONE, 4);
  sctpb_clear(&sctpb_a);
  CHECK(sctpb_send(1, 10));
  (void)sctpb_at(0, 0, &t);
  CHECK(sctpb_a.nout == 1 && t == 3);
  (void)sctpb_at(0, 1, &t);
  CHECK(t == 0);
  sctpb_tick(200);
  CHECK(sctpb_a.nout == 1);
}

/* RFC 9260 6.7: more gaps than a packet holds: the lowest ones that fit. */
static void test_sctprt_gaps_fill_packet(void) {
  const usz  fit = (SCTP_MTU - 12 - 16) / 4;
  wired_span b;
  sctpb_up(0);
  for (u32 i = 0; i < 1000; i++) { /* unordered: nothing is held */
    sctpb_clear(&sctpb_a);
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_data(1001 + 2 * i, 1, 0, 7, 1);
    sctpb_feed();
    CHECK(sctpb_a.nmsg == 1);
  }
  b = sctpb_sent(3);
  CHECK(sctpb_a.nout == 1 && sctpb_a.outn[0] == 12 + 16 + 4 * fit);
  CHECK(be_get_be16(b.p + 8) == fit && be_get_be16(b.p + 10) == 0);
  for (u32 i = 0; i < fit; i++) {
    CHECK(sctpb_word(b, 12 + 4 * i) == (2 * i + 2) * 0x10001);
  }
}

void test_sctp_rx(void) {
  test_sctprt_delayed_ack();
  test_sctprt_order_and_gaps();
  test_sctprt_unordered();
  test_sctprt_reassembly();
  test_sctprt_mixed_fragments();
  test_sctprt_wrap();
  test_sctprt_duplicates();
  test_sctprt_bad_stream();
  test_sctprt_stream_table_full();
  test_sctprt_evictions_bounded();
  test_sctprt_eviction_left_for_late();
  test_sctprt_no_user_data();
  test_sctprt_chunk_lengths();
  test_sctprt_padding();
  test_sctprt_unknown_chunks();
  test_sctprt_many_unknown_chunks();
  test_sctprt_wrong_tag();
  test_sctprt_far_tsn();
  test_sctprt_window_enforced();
  test_sctprt_tiny_chunks();
  test_sctprt_renege();
  test_sctprt_store_stuck();
  test_sctprt_largest_message();
  test_sctprt_not_established();
  test_sctprt_sack_bundled();
  test_sctprt_gaps_fill_packet();
}
