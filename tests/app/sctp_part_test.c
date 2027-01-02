#include "app/sctp_bench.h"
#include "app/webrtc/dcep/rtcdc.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Partial delivery, RFC 9260 6.9: a message larger than what is left of the
 * receive store. */

#define SCTPPT_N 1000

static u32 sctppt_tsn;

static void sctppt_up(int idata) {
  sctpb_offer(0, idata);
  sctpb_up_ext(0, 1 + idata, 1 << 20, SCTPB_PEER_TSN);
  sctpb_plain();
  sctppt_tsn = SCTPB_PEER_TSN;
}

/* Chunk i of message mid of stream sid, of last + 1 in all. */
static void sctppt_put(u16 sid, u32 mid, u32 i, u32 last, u8 un) {
  u8 fl = (u8)((i == 0) * 2 + (i == last) + un);
  sctpb_pkt(sctpb_a.my_tag);
  if (sctpb_a.s.idata) {
    sctpb_idata(sctppt_tsn++, sid, mid, i ? i : 51, fl, SCTPPT_N);
  } else {
    sctpb_data(sctppt_tsn++, sid, (u16)mid, fl, SCTPPT_N);
  }
  sctpb_a.nout = 0;
  sctpb_feed();
}

/* Piece i goes on where those before it end. */
static int sctppt_joined(u16 sid, u32 ppid) {
  u32 off = 0;
  for (usz i = 0; i < sctpb_a.nparts; i++) {
    const sctpb_piece* p = &sctpb_a.part[i];
    if (p->sid != sid || p->off != off || p->ppid != ppid) {
      return 0;
    }
    off += (u32)p->n;
  }
  return 1;
}

static int sctppt_state(void) {
  return sctpb_a.part[(sctpb_a.nparts - 1) % 64].state;
}

/* 9260-151: four messages at once do not fit. The longest goes up in
 * pieces; the others come whole. */
static void test_sctppt_relief(void) {
  u32 sum = 0;
  sctppt_up(1);
  for (u32 i = 0; i < 60; i++) {
    for (u16 sid = 0; sid < 4; sid++) {
      u32 tsn = sctppt_tsn;
      for (u32 k = 0; sid == 0 && k < SCTPPT_N; k++) {
        sum = sum * 31 + (u8)(tsn + k);
      }
      sctppt_put(sid, 0, i, 59, 0);
    }
  }
  CHECK(sctpb_a.nparts > 1 && sctppt_joined(0, 51));
  CHECK(sctppt_state() == SCTP_PART_END && sctpb_a.part_sum == sum);
  CHECK(sctpb_a.nmsg == 3 && sctpb_a.msg[0].n == 60 * SCTPPT_N);
  CHECK(sctpb_a.msg[0].sid == 1 && sctpb_a.msg[2].sid == 3);
  CHECK(sctpb_a.s.rx_n == 0 && sctpb_a.s.rx_nfree == SCTP_RX_BLOCKS);
  sctpb_clear(&sctpb_a);
  sctppt_put(0, 1, 0, 0, 0); /* the next one is whole again */
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.nparts == 0);
}

/* DATA: messages that wait for an earlier one of their stream fill the
 * store, and the one under way has to make room. */
static void sctppt_crowd(u32 first, u8 un) {
  sctppt_up(0);
  sctppt_tsn = first;
  for (u32 m = 1; m <= 135; m++) { /* stream 1 waits for its SSN 0 */
    sctppt_put(1, m, 0, 0, 0);
  }
  CHECK(sctpb_a.nmsg == 0);
  for (u32 i = 0; i < 64; i++) {
    sctppt_put(2, 0, i, 64, un);
  }
  CHECK(sctpb_a.nparts > 0 && sctppt_joined(2, 53));
  CHECK(sctppt_state() == SCTP_PART_MORE);
}

/* What waited behind a message in pieces comes right after it. */
static void test_sctppt_next(void) {
  sctppt_crowd(SCTPB_PEER_TSN, 0);
  sctpb_clear(&sctpb_a);
  sctppt_tsn++; /* the last chunk is late */
  sctppt_put(2, 1, 0, 0, 0);
  CHECK(sctpb_a.nmsg == 0 && sctpb_a.nparts == 0);
  sctppt_tsn -= 2;
  sctppt_put(2, 0, 64, 64, 0);
  CHECK(sctpb_a.nparts == 1 && sctppt_state() == SCTP_PART_END);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].sid == 2);
}

/* As long as there is room nothing comes in pieces. */
static void test_sctppt_not_needed(void) {
  for (int idata = 0; idata < 2; idata++) {
    sctppt_up(idata);
    for (u32 i = 0; i < 65; i++) {
      sctppt_put(1, 0, i, 64, 0);
    }
    CHECK(sctpb_a.nparts == 0 && sctpb_a.nmsg == 1);
    CHECK(sctpb_a.msg[0].n == 65 * SCTPPT_N);
  }
}

/* Ordered and unordered, and what comes after. */
static void test_sctppt_data(void) {
  for (u8 un = 0; un <= 4; un = (u8)(un + 4)) {
    sctppt_crowd(SCTPB_PEER_TSN, un);
    sctppt_put(2, 0, 64, 64, un);
    CHECK(sctppt_state() == SCTP_PART_END);
    sctpb_clear(&sctpb_a);
    sctppt_put(2, un ? 0 : 1, 0, 0, un);
    CHECK(sctpb_a.nmsg == 1 && sctpb_a.msg[0].sid == 2);
    sctpb_clear(&sctpb_a);
    sctppt_put(1, 0, 0, 0, 0);
    CHECK(sctpb_a.nmsg == 136);
  }
}

/* RFC 3758 3.6: the peer gives the rest up; so does a reset (RFC 6525
 * 5.2.2). */
static void test_sctppt_gone(void) {
  sctppt_crowd(SCTPB_PEER_TSN, 0);
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(192, 0);
  sctpb_u32(sctppt_tsn++);
  sctpb_u32(0x00020000);
  sctpb_feed();
  CHECK(sctpb_a.nparts == 1 && sctppt_state() == SCTP_PART_GONE);
  sctppt_put(2, 1, 0, 0, 0);
  CHECK(sctpb_a.nmsg == 1 && sctpb_a.nparts == 1);
  sctppt_crowd(SCTPB_PEER_TSN, 4); /* unordered: no stream is named */
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(192, 0);
  sctpb_u32(sctppt_tsn++);
  sctpb_feed();
  CHECK(sctpb_a.nparts == 1 && sctppt_state() == SCTP_PART_GONE);
  sctppt_crowd(SCTPB_PEER_TSN, 0);
  sctpb_clear(&sctpb_a);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(130, 0);
  sctpb_u32(0x000d0012);
  sctpb_u32(SCTPB_PEER_TSN);
  sctpb_u32(0);
  sctpb_u32(sctppt_tsn - 1);
  sctpb_u16(2);
  sctpb_feed();
  CHECK(sctpb_a.nparts == 1 && sctppt_state() == SCTP_PART_GONE);
  CHECK(sctpb_a.nreset == 1);
}

/* RFC 8260 2.3.1: by stream, order and MID. */
static void test_sctppt_gone_idata(void) {
  sctppt_up(1);
  for (u32 i = 0; i < 60; i++) {
    for (u16 sid = 0; sid < 4; sid++) {
      sctppt_put(sid, 0, i, 99, sid ? 0 : 4);
    }
  }
  CHECK(sctpb_a.nparts && sctppt_state() == SCTP_PART_MORE);
  CHECK(sctppt_joined(0, 51));
  for (u32 un = 0; un < 2; un++) {
    sctpb_clear(&sctpb_a);
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_chunk(194, 0);
    sctpb_u32(sctppt_tsn++);
    sctpb_u32(un);
    sctpb_u32(0);
    sctpb_feed();
    CHECK(sctpb_a.nparts == un);
  }
  CHECK(sctppt_state() == SCTP_PART_GONE);
}

/* RFC 8841 6.1: the largest message is no larger in pieces. */
static void test_sctppt_limit(void) {
  sctppt_crowd(SCTPB_PEER_TSN, 0);
  for (u32 i = 64; i < 65; i++) {
    sctppt_put(2, 0, i, 99, 0);
  }
  CHECK(sctpb_a.downs == 0);
  sctppt_put(2, 0, 65, 99, 0);
  CHECK(sctpb_a.downs == 1 && be_get_be16(sctpb_sent(6).p) == 13);
}

/* ---- data channels know whole messages only (RFC 8831 6.6) ---- */

static rtcdc sctppt_d;
#define SCTPPT_CH 7
static usz sctppt_got[SCTPPT_CH];
static u32 sctppt_sum[SCTPPT_CH];
static usz sctppt_closed;

static void sctppt_cb_send(void* ctx, wired_span p) {
  sctpb_end* e = ctx;
  if (e->nout < SCTPB_OUT) {
    bytes_memcpy(e->out[e->nout], p.p, p.n);
    e->outn[e->nout++] = p.n;
  }
}
static void sctppt_cb_up(void* ctx) { (void)ctx; }
static void sctppt_cb_down(void* ctx, int why) {
  (void)ctx;
  (void)why;
}
static void sctppt_cb_open(void* ctx, u16 sid, wired_span l, wired_span p) {
  (void)ctx;
  (void)sid;
  (void)l;
  (void)p;
}
static void sctppt_cb_msg(void* ctx, u16 sid, int text, wired_span m) {
  (void)ctx;
  CHECK(text == 0 && m.n == 60 * SCTPPT_N);
  sctppt_got[sid / 2 % SCTPPT_CH]++;
  sctppt_sum[sid / 2 % SCTPPT_CH] = sctpb_sum(m);
}
static void sctppt_cb_close(void* ctx, u16 sid) {
  (void)ctx;
  (void)sid;
  sctppt_closed++;
}

static const rtcdc_io sctppt_io = {
    &sctpb_a,       sctppt_cb_send, sctppt_cb_up,   sctppt_cb_down,
    sctppt_cb_open, sctppt_cb_msg,  sctppt_cb_close};

/* The association of A inside a set of channels. */
static void sctppt_dc_up(void) {
  const sctp_cfg cfg = {.local_port = 5000, .remote_port = 5000};
  sctppt_up(1);
  CHECK(rtcdc_init(&sctppt_d, &cfg, 0));
  sctppt_d.s    = sctpb_a.s;
  sctppt_closed = 0;
  bytes_memset(sctppt_got, 0, sizeof sctppt_got);
}

static void sctppt_dc_feed(void) {
  sctpb_a.nout = 0;
  rtcdc_on_packet(&sctppt_d, sctpb_a.now, sctpb_done(), &sctppt_io);
}

/* DATA_CHANNEL_OPEN without a label on the streams 0, 2, .. */
static void sctppt_dc_open(u16 n) {
  sctppt_dc_up();
  for (u16 i = 0; i < n; i++) {
    sctpb_pkt(sctpb_a.my_tag);
    sctpb_idata(sctppt_tsn++, (u16)(2 * i), 0, 50, 3, 0);
    sctpb_u32(0x03000100);
    sctpb_u32(0);
    sctpb_u32(0);
    sctppt_dc_feed();
  }
}

/* One message of 60 chunks on each of the n, side by side, up to chunk to;
 * what the bytes of each add up to. */
static void sctppt_dc_side(u16 n, u32 to, u32* sum) {
  for (u32 i = 0; i < to; i++) {
    for (u16 c = 0; c < n; c++) {
      for (u32 k = 0; k < SCTPPT_N; k++) {
        sum[c] = sum[c] * 31 + (u8)(sctppt_tsn + k);
      }
      sctpb_pkt(sctpb_a.my_tag);
      sctpb_idata(
          sctppt_tsn++, (u16)(2 * c), 1, i ? i : 53,
          (u8)((i == 0) * 2 + (i == 59)), SCTPPT_N);
      sctppt_dc_feed();
    }
  }
}

static usz sctppt_dc_used(void) {
  return (usz)sctppt_d.part[0].used + sctppt_d.part[1].used;
}

/* One message in pieces, and two at the same time: each gets its own
 * bytes. */
static void test_sctppt_channels(void) {
  for (u16 n = 4; n <= 5; n++) {
    u32 sum[SCTPPT_CH] = {0};
    sctppt_dc_open(n);
    sctppt_dc_side(n, 58, sum);
    CHECK(sctppt_dc_used() == n - 3u);
    sctppt_dc_open(n);
    bytes_memset(sum, 0, sizeof sum);
    sctppt_dc_side(n, 60, sum);
    CHECK(sctppt_closed == 0 && sctppt_dc_used() == 0);
    for (u16 c = 0; c < n; c++) {
      CHECK(sctppt_got[c] == 1 && sctppt_sum[c] == sum[c]);
      CHECK(!sctp_resetting(&sctppt_d.s, (u16)(2 * c)));
    }
  }
}

/* A third at the same time finds no buffer: its channel is reset, and the
 * others get theirs. */
static void test_sctppt_channel_too_many(void) {
  u32 sum[SCTPPT_CH] = {0};
  usz reset = 0, got = 0;
  sctppt_dc_open(7);
  sctppt_dc_side(7, 60, sum);
  for (u16 c = 0; c < 7; c++) {
    int gone = sctp_resetting(&sctppt_d.s, (u16)(2 * c));
    reset += gone != 0;
    got += sctppt_got[c];
    CHECK(sctppt_got[c] == !gone && (gone || sctppt_sum[c] == sum[c]));
  }
  CHECK(reset > 0 && got >= RTCDC_PARTS && sctppt_dc_used() == 0);
  CHECK(sctp_state(&sctppt_d.s) == SCTP_ESTABLISHED);
}

/* A message given up half way (RFC 8260 2.3.1) gives its buffer back. */
static void test_sctppt_channel_gone(void) {
  u32 sum[SCTPPT_CH] = {0};
  sctppt_dc_open(4);
  sctppt_dc_side(4, 50, sum);
  CHECK(sctppt_dc_used() == 1);
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(194, 0);
  sctpb_u32(sctppt_tsn - 1 + 1);
  for (u32 c = 0; c < 4; c++) {
    sctpb_u32(2 * c << 16);
    sctpb_u32(1);
  }
  sctppt_dc_feed();
  CHECK(sctppt_dc_used() == 0 && sctppt_closed == 0);
  CHECK(sctppt_d.s.rx_nfree == SCTP_RX_BLOCKS);
}

/* The longest message begun has to wait for an earlier one of its stream:
 * then the next longest opens the window. */
static void test_sctppt_second_best(void) {
  sctppt_up(1);
  for (u32 i = 0; i < 65; i++) {
    sctppt_put(1, 1, i, 99, 0); /* MID 0 is not there */
  }
  for (u32 i = 0; i < 60; i++) {
    sctppt_put(2, 0, i, 99, 0);
    sctppt_put(3, 0, i, 99, SCTP_F_UNORD);
    sctppt_put(4, 0, i, 99, 0);
  }
  CHECK(sctpb_a.nparts > 0 && !sctpb_a.downs);
  CHECK(sctpb_a.part[0].sid != 1 && sctp_rx_window(&sctpb_a.s) > 0);
  CHECK(sctpb_a.s.rx_cum == sctppt_tsn - 1); /* none was refused */
}

static void sctppt_begin(u16 sid, u32 mid, u32 n, u8 un) {
  for (u32 i = 0; i < n; i++) {
    sctppt_put(sid, mid, i, 99, un);
  }
}

/* RFC 8260 2.1: an unordered message has no turn to wait for, whatever its
 * MID. Here nothing else can be given in pieces. */
static void test_sctppt_unordered_mid(void) {
  sctppt_up(1);
  for (u32 mid = 1; mid < 4; mid++) {
    sctppt_begin(1, mid, 50, 0); /* MID 0 is not there */
  }
  sctppt_begin(3, 7, 60, SCTP_F_UNORD);
  CHECK(sctpb_a.nparts > 0 && sctpb_a.part[0].sid == 3 && !sctpb_a.downs);
}

/* RFC 6525 5.2.2 E2: the peer's reset of stream sid waits for TSN last. */
static void sctppt_ask_reset(u32 last, u16 sid) {
  sctpb_pkt(sctpb_a.my_tag);
  sctpb_chunk(130, 0);
  sctpb_u32(0x000d0012);
  sctpb_u32(SCTPB_PEER_TSN);
  sctpb_u32(sctpb_a.my_tsn - 1);
  sctpb_u32(last);
  sctpb_u16(sid);
  sctpb_u16(0);
  sctpb_feed();
}

/* RFC 6525 5.2.2 E2: what comes past the point of a reset is of the
 * stream's next life. The chunk that fills the store also lets the reset
 * happen: the longest message waits for it, the second longest is given. */
static void test_sctppt_past_reset(void) {
  sctppt_up(1);
  sctppt_ask_reset(SCTPB_PEER_TSN, 1);
  sctppt_tsn++; /* the last before the reset is late */
  sctppt_begin(1, 0, 60, 0);
  sctppt_begin(3, 0, 50, 0);
  sctppt_begin(4, 0, 45, 0);
  sctppt_begin(5, 0, 43, 0);
  CHECK(sctpb_a.nparts == 0 && sctpb_a.nreset == 0);
  sctppt_tsn = SCTPB_PEER_TSN;
  sctppt_begin(2, 0, 1, 0);
  CHECK(sctpb_a.nreset == 1 && sctpb_a.reset[0] == 1);
  CHECK(sctpb_a.nparts == 1 && sctpb_a.part[0].sid == 3);
}

static void sctppt_first_piece(void) {
  sctppt_up(1);
  for (u32 i = 0; i < 400 && !sctpb_a.nparts; i++) {
    sctppt_put((u16)(i % 4), 0, i / 4, 99, 0);
  }
  CHECK(sctpb_a.nparts == 1 && !sctpb_a.downs);
}

/* RFC 8260 2.1: an FSN that was handed over does not come again. */
static void test_sctppt_past_fsn(void) {
  for (u32 fsn = 0; fsn < 4; fsn += 3) {
    sctppt_first_piece();
    sctppt_put(0, 0, fsn, 99, 0);
    CHECK(sctpb_a.downs == 1 && sctpb_a.nparts == 1 && sctpb_a.nmsg == 0);
  }
}

void test_sctp_part(void) {
  test_sctppt_past_fsn();
  test_sctppt_relief();
  test_sctppt_not_needed();
  test_sctppt_data();
  test_sctppt_next();
  test_sctppt_gone();
  test_sctppt_gone_idata();
  test_sctppt_limit();
  test_sctppt_channels();
  test_sctppt_channel_too_many();
  test_sctppt_channel_gone();
  test_sctppt_second_best();
  test_sctppt_unordered_mid();
  test_sctppt_past_reset();
}
