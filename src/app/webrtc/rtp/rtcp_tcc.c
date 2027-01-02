#include "app/webrtc/rtp/rtcp_tcc.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"

/* Octets before the first chunk: number, count, time, count of reports. */
#define RTCP_TCC_HEAD 8

/* ---- chunks (3.1.2) ---- */

static u32 rtcp_tcc_chunk(const rtcp_tcc_rd* r) {
  return be_get_be16(r->fci.p + r->chunk);
}

/* Packets a chunk speaks of. */
static u32 rtcp_tcc_len(u32 c) {
  static const u8 vector[2] = {14, 7};
  return c >> 15 ? vector[c >> 14 & 1] : c & 0x1fff;
}

/* Bits of its symbol k and where they are. */
static u32 rtcp_tcc_vector(u32 c, u32 k) {
  return c >> 14 & 1 ? c >> (12 - 2 * k) & 3 : c >> (13 - k) & 1;
}

static u32 rtcp_tcc_symbol(u32 c, u32 k) {
  return c >> 15 ? rtcp_tcc_vector(c, k) : c >> 13 & 3;
}

/* ---- the head ---- */

static int rtcp_tcc_more(const rtcp_tcc_rd* r, u64 done, usz at) {
  return done < r->left && at + 2 <= r->fci.n;
}

/* The times follow the last chunk; 0 = the chunks are cut short. */
static usz rtcp_tcc_deltas(const rtcp_tcc_rd* r) {
  usz at   = RTCP_TCC_HEAD;
  u64 done = 0;
  while (rtcp_tcc_more(r, done, at)) {
    done += rtcp_tcc_len(be_get_be16(r->fci.p + at));
    at += 2;
  }
  return done < r->left ? 0 : at;
}

/* 24 bits with a sign, of 64 ms each. */
static i64 rtcp_tcc_ref(const u8* p) {
  return (i64)((i32)(be_get_be32(p) & 0xffffff00) >> 8) * 64 * RTCP_TCC_PER_MS;
}

static int rtcp_tcc_is(const rtcp_pkt* p, rtcp_fb* fb) {
  return rtcp_get_fb(p, RTCP_PT_RTPFB, RTCP_FMT_TCC, fb) &&
         fb->fci.n >= RTCP_TCC_HEAD;
}

int rtcp_tcc_open(const rtcp_pkt* p, rtcp_tcc_rd* r) {
  rtcp_fb fb;
  if (!rtcp_tcc_is(p, &fb)) {
    return 0;
  }
  *r = (rtcp_tcc_rd){
      .fci   = fb.fci,
      .seq   = be_get_be16(fb.fci.p),
      .left  = be_get_be16(fb.fci.p + 2),
      .chunk = RTCP_TCC_HEAD,
      .at    = rtcp_tcc_ref(fb.fci.p + 4)};
  r->delta = r->left > RTCP_TCC_MAX ? 0 : rtcp_tcc_deltas(r);
  return r->delta != 0;
}

/* ---- packets ---- */

/* The chunk that has the next symbol: an empty run has none. */
static void rtcp_tcc_seek(rtcp_tcc_rd* r) {
  while (r->k >= rtcp_tcc_len(rtcp_tcc_chunk(r))) {
    r->chunk += 2;
    r->k = 0;
  }
}

/* 3.1.5: one octet, or two with a sign. */
static i64 rtcp_tcc_delta(const u8* p, u32 octets) {
  return octets == 1 ? p[0] : (i32)((u32)be_get_be16(p) << 16) >> 16;
}

/* Symbols 1 and 2 are as many octets of time; 3 came without one. */
static int rtcp_tcc_time(rtcp_tcc_rd* r, rtcp_tcc_pkt* k, u32 octets) {
  k->got  = 1;
  k->when = octets < 3;
  if (!k->when) {
    return 1;
  }
  if (r->fci.n - r->delta < octets) {
    r->left = 0;
    return 0;
  }
  r->at += rtcp_tcc_delta(r->fci.p + r->delta, octets);
  r->delta += octets;
  k->at = r->at;
  return 1;
}

int rtcp_tcc_next(rtcp_tcc_rd* r, rtcp_tcc_pkt* k) {
  u32 s;
  if (!r->left) {
    return 0;
  }
  rtcp_tcc_seek(r);
  s  = rtcp_tcc_symbol(rtcp_tcc_chunk(r), r->k++);
  *k = (rtcp_tcc_pkt){.seq = r->seq++};
  r->left--;
  return s == 0 || rtcp_tcc_time(r, k, s);
}
