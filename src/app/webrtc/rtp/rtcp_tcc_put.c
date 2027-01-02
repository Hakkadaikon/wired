#include "app/webrtc/rtp/rtcp_tcc.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/num.h"

/* The writer: vectors of seven two-bit symbols, which say everything in two
 * octets for seven packets. */

#define RTCP_TCC_SYMS 7

/* A report being put together. */
typedef struct {
  u16 base;                  /* number of the first packet */
  usz n;                     /* packets */
  u64 ref;                   /* of 64 ms each */
  u64 last;                  /* ms of the last packet that came */
  u8  sym[RTCP_CC_LOG];      /* by packet; also the octets of its time */
  u8  time[2 * RTCP_CC_LOG]; /* the times */
  usz time_n;                /* octets used in it */
} rtcp_tcc_wr;

/* ---- what came ---- */

static i64 rtcp_tcc_since(const rtcp_tcc_wr* w, const rtcp_cc_ent* e) {
  return ((i64)e->ms - (i64)w->last) * RTCP_TCC_PER_MS;
}

/* Octets its time takes, 0 = none can say it: it is left out. */
static u8 rtcp_tcc_octets(i64 d) {
  u8 small = d >= 0 && d <= 255;
  return d == (i32)((u32)d << 16) >> 16 ? 2 - small : 0;
}

/* Each packet is reported as received once (3.1.1). */
static void rtcp_tcc_add(rtcp_tcc_wr* w, usz i, rtcp_cc_ent* e) {
  i64 d     = rtcp_tcc_since(w, e);
  u8* p     = w->time + w->time_n;
  w->sym[i] = rtcp_tcc_octets(d);
  if (!w->sym[i]) {
    return;
  }
  be_put_be16(p, (u16)d);
  p[0] = w->sym[i] == 1 ? (u8)d : p[0];
  w->time_n += w->sym[i];
  w->last = e->ms;
  e->told = 1;
}

/* The first one that came sets the time the others are counted from. */
static usz rtcp_tcc_first(rtcp_cc_log* l, rtcp_tcc_wr* w) {
  usz          i = 0;
  rtcp_cc_ent* e = 0;
  while (i < w->n && !(e = rtcp_cc_untold(l, (u16)(w->base + i)))) {
    i++;
  }
  w->ref  = e ? e->ms / 64 : 0;
  w->last = w->ref * 64;
  return i;
}

static void rtcp_tcc_fill(rtcp_cc_log* l, rtcp_tcc_wr* w) {
  for (usz i = rtcp_tcc_first(l, w); i < w->n; i++) {
    rtcp_cc_ent* e = rtcp_cc_untold(l, (u16)(w->base + i));
    if (e) {
      rtcp_tcc_add(w, i, e);
    }
  }
}

/* ---- writing ---- */

static void rtcp_tcc_put16(wired_obuf* out, u32 v) {
  u8 b[2];
  be_put_be16(b, (u16)v);
  wired_obuf_put(out, wired_span_of(b, sizeof b));
}

static void rtcp_tcc_put_syms(wired_obuf* out, const rtcp_tcc_wr* w, usz at) {
  u32 c = 3;
  for (usz i = at; i < at + RTCP_TCC_SYMS; i++) {
    c = c << 2 | (i < w->n ? w->sym[i] : 0);
  }
  rtcp_tcc_put16(out, c);
}

static usz rtcp_tcc_size(const rtcp_tcc_wr* w) {
  usz chunks = (w->n + RTCP_TCC_SYMS - 1) / RTCP_TCC_SYMS;
  return 8 + 2 * chunks + w->time_n;
}

static void rtcp_tcc_put_fci(wired_obuf* out, const rtcp_tcc_wr* w, u8 count) {
  static const u8 zero[3] = {0};
  rtcp_tcc_put16(out, w->base);
  rtcp_tcc_put16(out, (u32)w->n);
  rtcp_tcc_put16(out, (u32)(w->ref >> 8));
  rtcp_tcc_put16(out, (u32)(w->ref << 8) | count);
  for (usz i = 0; i < w->n; i += RTCP_TCC_SYMS) {
    rtcp_tcc_put_syms(out, w, i);
  }
  wired_obuf_put(out, wired_span_of(w->time, w->time_n));
  wired_obuf_put(out, wired_span_of(zero, -rtcp_tcc_size(w) & 3));
}

/* ---- the report ---- */

/* Octets of the longest report on n packets. */
static usz rtcp_tcc_most(usz n) { return 12 + 8 + 2 * (n / 7 + 1) + 2 * n + 3; }

static usz rtcp_tcc_write(
    wired_obuf* out, u32 sender, u32 media, const rtcp_tcc_wr* w, u8 count) {
  usz len = rtcp_put_fb_head(
      out, RTCP_FB(RTCP_PT_RTPFB, RTCP_FMT_TCC), sender, media,
      (rtcp_tcc_size(w) + 3) & ~(usz)3);
  rtcp_tcc_put_fci(out, w, count);
  return len;
}

usz rtcp_put_tcc(
    wired_obuf* out, u32 sender, u32 media, rtcp_cc_log* l, u8* count) {
  rtcp_tcc_wr w = {.n = rtcp_cc_count(l)};
  if (!w.n || !obuf_fits(out, rtcp_tcc_most(w.n))) {
    return 0;
  }
  w.base = (u16)(l->hi - (w.n - 1));
  rtcp_tcc_fill(l, &w);
  l->lo    = (u16)(l->hi + 1);
  l->fresh = 0;
  return rtcp_tcc_write(out, sender, media, &w, (*count)++);
}
