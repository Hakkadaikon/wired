#include "app/webrtc/rtp/opuspl.h"
#include "app/webrtc/rtp/vp8pl.h"
#include "common/bytes/util/bytes.h"
#include "rtp_vectors.h"
#include "test.h"

/* Payload formats: VP8 (RFC 7741) and Opus (RFC 7587, RFC 6716 3). */

static u8       rtpplt_frame[4096];
static u8       rtpplt_buf[4096];
static vp8pl_rx rtpplt_rx;
static usz      rtpplt_frames;
static usz      rtpplt_len;
static u32      rtpplt_ts;
static int      rtpplt_key;
static int      rtpplt_same;

static void rtpplt_on_frame(void* ctx, wired_span f, u32 ts, int key) {
  CHECK(ctx == &rtpplt_rx);
  rtpplt_frames++;
  rtpplt_len  = f.n;
  rtpplt_ts   = ts;
  rtpplt_key  = key;
  rtpplt_same = bytes_span_eq(f, wired_span_of(rtpplt_frame, f.n));
}

static const vp8pl_sink rtpplt_sink = {&rtpplt_rx, rtpplt_on_frame};

static void rtpplt_reset(void) {
  vp8pl_rx_init(&rtpplt_rx, wired_mspan_of(rtpplt_buf, sizeof rtpplt_buf));
  rtpplt_frames = 0;
}

static wired_span rtpplt_make(usz n, int key) {
  static const u8 head[6] = {0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a};
  for (usz i = 0; i < n; i++) {
    rtpplt_frame[i] = (u8)(i * 11);
  }
  bytes_memcpy(rtpplt_frame, head, n < 6 ? n : 6);
  rtpplt_frame[0] |= (u8)!key;
  return wired_span_of(rtpplt_frame, n);
}

static void rtpplt_push(wired_span payload, u32 ts, int marker, int gap) {
  rtp_hdr h = {0};
  h.ts      = ts;
  h.marker  = (u8)marker;
  h.payload = payload;
  vp8pl_rx_push(&rtpplt_rx, &h, gap, &rtpplt_sink);
}

static void rtpplt_str(const char* s, usz n, u32 ts, int marker) {
  rtpplt_push(wired_span_of((const u8*)s, n), ts, marker, 0);
}

/* Send a frame in payloads of at most max; leave out packet drop. Returns
 * how many there are. */
static usz rtpplt_send(wired_span f, u32 ts, usz max, usz drop) {
  u8  b[1500];
  usz off = 0, i = 0;
  for (;; i++) {
    wired_obuf out = obuf_of(b, sizeof b);
    if (!vp8pl_split(f, &off, max, 5, &out)) {
      return i;
    }
    CHECK(out.len <= max);
    if (i != drop) {
      rtpplt_push(wired_span_of(b, out.len), ts, off == f.n, i == drop + 1);
    }
  }
}

#define RTPPLT_NONE ((usz) - 2)

/* The same payloads as pion's VP8Payloader with a 15-bit PictureID. */
static void test_vp8pl_split_matches_pion(void) {
  const wired_span want[3] = {
      {vp8v_0, sizeof vp8v_0},
      {vp8v_1, sizeof vp8v_1},
      {vp8v_2, sizeof vp8v_2}};
  u8  f[25], b[14];
  usz off = 0;
  for (usz i = 0; i < 25; i++) {
    f[i] = (u8)i;
  }
  f[0] = 0x10;
  for (usz i = 0; i < 3; i++) {
    wired_obuf out = obuf_of(b, sizeof b);
    CHECK(vp8pl_split(wired_span_of(f, 25), &off, 14, 0, &out) == want[i].n);
    CHECK(bytes_span_eq(wired_span_of(b, out.len), want[i]));
  }
  wired_obuf out = obuf_of(b, 4);
  CHECK(vp8pl_split(wired_span_of(f, 25), &off, 14, 0, &out) == 0);
  off = 0;
  CHECK(vp8pl_split(wired_span_of(f, 25), &off, 14, 0, &out) == 0);
  CHECK(off == 0 && out.len == 0);
  out = obuf_of(b, sizeof b); /* PictureID 0x7fff, then 0 again */
  CHECK(vp8pl_split(wired_span_of(f, 25), &off, 14, 0xffff, &out) == 14);
  CHECK(b[2] == 0xff && b[3] == 0xff);
}

static void test_vp8pl_round_trip(void) {
  static const usz sizes[6] = {10, 11, 96, 97, 1000, 4096};
  rtpplt_reset();
  for (usz i = 0; i < 6; i++) {
    wired_span f = rtpplt_make(sizes[i], i == 0);
    usz        n = rtpplt_send(f, 3000 * (u32)i, 100, RTPPLT_NONE);
    CHECK(n == (sizes[i] + 95) / 96);
    CHECK(rtpplt_frames == i + 1 && rtpplt_len == sizes[i] && rtpplt_same);
    CHECK(rtpplt_ts == 3000 * i && rtpplt_key == (i == 0));
  }
  CHECK(rtpplt_rx.need_key == 0);
}

/* RFC 7741 4.5.1: an incomplete frame is dropped whichever packet is
 * missing, and so is everything up to the next key frame. */
static void test_vp8pl_loss(void) {
  for (usz drop = 0; drop < 4; drop++) {
    rtpplt_reset();
    rtpplt_send(rtpplt_make(50, 1), 0, 100, RTPPLT_NONE);
    rtpplt_send(rtpplt_make(40, 0), 1, 14, drop);
    CHECK(rtpplt_frames == 1);
    u8 s[3] = {0x10, 0x11, 0};
    /* the next frame's first packet: the gap shows here for the last */
    rtpplt_push(wired_span_of(s, 3), 2, 1, drop == 3);
    CHECK(rtpplt_frames == 1 && rtpplt_rx.need_key == 1);
    rtpplt_send(rtpplt_make(40, 0), 3, 100, RTPPLT_NONE);
    CHECK(rtpplt_frames == 1);
    rtpplt_send(rtpplt_make(40, 1), 4, 100, RTPPLT_NONE);
    rtpplt_send(rtpplt_make(41, 0), 5, 100, RTPPLT_NONE);
    CHECK(rtpplt_frames == 3 && rtpplt_rx.need_key == 0);
  }
}

/* RFC 7741 4.2: every combination of the extension bits, read up to the
 * last octet that leaves no payload. */
static void test_vp8pl_descriptors(void) {
  u8         p[8] = {0x90, 0, 0x11, 1, 2, 3, 4, 5};
  vp8pl_desc d;
  for (u32 e = 0; e < 16; e++) {
    p[1]    = (u8)(e << 4 | 0x0f); /* RSV is ignored */
    usz len = 2 + (usz)(e >> 3) + (usz)(e >> 2 & 1) + (usz)((e & 3) != 0);
    CHECK(vp8pl_desc_read(wired_span_of(p, len + 1), &d) == 1);
    CHECK(d.len == len && d.start == 1);
    for (usz n = 0; n <= len; n++) {
      CHECK(vp8pl_desc_read(wired_span_of(p, n), &d) == 0);
    }
  }
  p[1] = 0x80;
  p[2] = 0x80; /* 15-bit PictureID */
  CHECK(vp8pl_desc_read(wired_span_of(p, 5), &d) == 1 && d.len == 4);
  CHECK(vp8pl_desc_read(wired_span_of(p, 4), &d) == 0);
  CHECK(vp8pl_desc_read(wired_span_of((const u8*)"\x11x", 2), &d) == 1);
  CHECK(d.start == 0 && d.len == 1); /* S of partition 1 */
  CHECK(vp8pl_desc_read(wired_span_of((const u8*)"\x70x", 2), &d) == 1);
  CHECK(d.start == 1 && d.len == 1); /* R and N */
}

/* Partitions in packets of their own (RFC 7741 4.6.3), padding-only packets
 * between them, and what ends a frame early. */
static void test_vp8pl_packets(void) {
  rtpplt_reset();
  rtpplt_str("\x10\x10\x02\x00\x9d\x01\x2a", 7, 1, 0);
  rtpplt_str("", 0, 1, 0);
  rtpplt_str("\x11\x01\x02\x03\x04", 5, 1, 1);
  CHECK(rtpplt_frames == 1 && rtpplt_len == 10 && rtpplt_key == 1);
  rtpplt_str("\x10\x11\x02\x00", 4, 2, 0);
  rtpplt_str("\x00\x01", 2, 3, 1); /* another timestamp */
  CHECK(rtpplt_frames == 1 && rtpplt_rx.need_key == 1);
  rtpplt_reset();
  rtpplt_str("\x10\x10\x02\x00\x9d\x01\x2a\1\2\3\4", 11, 1, 1);
  rtpplt_str("\x10\x11\x02\x00", 4, 2, 0);
  rtpplt_str("\x10\x11\x02\x00", 4, 3, 1); /* the one before never ended */
  CHECK(rtpplt_frames == 1 && rtpplt_rx.need_key == 1);
  rtpplt_reset();
  rtpplt_str("\x10\x10\x02\x00\x9d\x01\x2b\1\2\3\4", 11, 1, 1); /* start code */
  rtpplt_str("\x10\x10\x02\x00\x9d\x01\x2a\1\2", 9, 1, 1);      /* 8 octets */
  rtpplt_str("\x10\x11\x02", 3, 1, 1);                          /* 2 octets */
  rtpplt_str("\x00\x11\x02\x03", 4, 1, 1);                      /* no start */
  rtpplt_str("\x90", 1, 1, 1);
  CHECK(rtpplt_frames == 0 && rtpplt_rx.need_key == 1);
}

/* A frame one octet larger than the buffer. */
static void test_vp8pl_too_large(void) {
  rtpplt_reset();
  vp8pl_rx_init(&rtpplt_rx, wired_mspan_of(rtpplt_buf, 200));
  rtpplt_send(rtpplt_make(201, 1), 1, 100, RTPPLT_NONE);
  CHECK(rtpplt_frames == 0 && rtpplt_rx.need_key == 1);
  rtpplt_send(rtpplt_make(200, 1), 2, 100, RTPPLT_NONE);
  CHECK(rtpplt_frames == 1 && rtpplt_same);
}

static u32 rtpplt_opus(u8 toc, u8 second, usz n) {
  u8 p[2] = {toc, second};
  return opuspl_samples(wired_span_of(p, n));
}

/* 7587-008, 009: RFC 6716 Table 2, one configuration of each row's sizes,
 * and the frame count codes. */
static void test_opuspl_samples(void) {
  static const u16 silk[4] = {480, 960, 1920, 2880};
  static const u16 celt[4] = {120, 240, 480, 960};
  for (u32 c = 0; c < 32; c++) {
    u32 want = c >= 16 ? celt[c & 3] : silk[c < 12 ? c & 3 : c & 1];
    CHECK(rtpplt_opus((u8)(c << 3), 0, 1) == want);
    CHECK(rtpplt_opus((u8)(c << 3 | 4), 0, 1) == want); /* stereo */
    CHECK(rtpplt_opus((u8)(c << 3 | 1), 0, 1) == 2 * want);
    CHECK(rtpplt_opus((u8)(c << 3 | 2), 0, 1) == 2 * want);
  }
  CHECK(rtpplt_opus(16 << 3 | 3, 48, 2) == 5760);
  CHECK(rtpplt_opus(16 << 3 | 3, 0xc0 | 48, 2) == 5760); /* v and p bits */
  CHECK(rtpplt_opus(16 << 3 | 3, 49, 2) == 0);
  CHECK(rtpplt_opus(3 << 3 | 3, 2, 2) == 5760);
  CHECK(rtpplt_opus(3 << 3 | 3, 3, 2) == 0);
  CHECK(rtpplt_opus(3, 0, 2) == 0);
  CHECK(rtpplt_opus(3, 1, 1) == 0);
  CHECK(opuspl_samples(wired_span_of(0, 0)) == 0);
}

void test_rtppl(void) {
  test_vp8pl_split_matches_pion();
  test_vp8pl_round_trip();
  test_vp8pl_loss();
  test_vp8pl_descriptors();
  test_vp8pl_packets();
  test_vp8pl_too_large();
  test_opuspl_samples();
}
