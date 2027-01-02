/* libFuzzer harness for the RTCP that feeds the rate control: transport-wide
 * feedback, REMB and RFC 8888, and the controllers behind them. The input is
 * a script: an octet n, then n * 4 octets of one compound packet, read from a
 * heap block of exactly its size. Checked: a report gives no more packets
 * than it may, the rate stays within its limits, and what the writers put
 * out is what the readers take. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/webrtc/cc/rcmath.c"
#include "app/webrtc/cc/rcnada.c"
#include "app/webrtc/cc/rcnada_loss.c"
#include "app/webrtc/cc/rcnada_rate.c"
#include "app/webrtc/cc/rcrate.c"
#include "app/webrtc/cc/rctfrc.c"
#include "app/webrtc/rtp/rtcp.c"
#include "app/webrtc/rtp/rtcp_ccfb.c"
#include "app/webrtc/rtp/rtcp_ccfb_get.c"
#include "app/webrtc/rtp/rtcp_cclog.c"
#include "app/webrtc/rtp/rtcp_fb.c"
#include "app/webrtc/rtp/rtcp_get.c"
#include "app/webrtc/rtp/rtcp_put.c"
#include "app/webrtc/rtp/rtcp_remb.c"
#include "app/webrtc/rtp/rtcp_tcc.c"
#include "app/webrtc/rtp/rtcp_tcc_put.c"
#include "common/bytes/text/text.c"

typedef struct {
  rcrate      rate;
  rtcp_cc_log log;
  u64         now;
  u8          count;
} fz_state;

static void fz_rate_ok(const fz_state* f) {
  u32 bps = rcrate_bps(&f->rate);
  if (bps < RCRATE_MIN || bps > RCRATE_MAX) {
    abort();
  }
}

static void fz_tcc(fz_state* f, const rtcp_pkt* k) {
  rtcp_tcc_rd  r;
  rtcp_tcc_pkt one;
  usz          n = 0;
  if (!rtcp_tcc_open(k, &r)) {
    return;
  }
  while (rtcp_tcc_next(&r, &one)) {
    if (++n > RTCP_TCC_MAX) {
      abort();
    }
    if (one.got && one.when) {
      rcnada_packet(
          &f->rate.nada, f->now, (i64)(f->now * 1024 / 1000),
          one.at * 1024 / (1000 * RTCP_TCC_PER_MS), 1200);
      rtcp_cc_on_rtp(&f->log, f->now, one.seq, 0);
    } else {
      rcnada_lost(&f->rate.nada, 1);
    }
  }
  rcrate_feedback(&f->rate, f->now, (int)(n & 1));
}

static void fz_ccfb(fz_state* f, const rtcp_pkt* k) {
  rtcp_cc_block  b;
  rtcp_cc_metric m;
  usz            off = 0;
  u32            rts;
  if (!rtcp_cc_time(k, &rts)) {
    return;
  }
  while (rtcp_cc_next(k, &off, &b)) {
    for (usz i = 0; rtcp_cc_get(&b, i, &m); i++) {
      rcnada_packet(&f->rate.nada, f->now, 0, (i64)rts - m.ato, 1200);
    }
  }
  rcrate_feedback(&f->rate, f->now, 1);
}

static void fz_remb(fz_state* f, const rtcp_pkt* k) {
  u64 bps;
  if (rtcp_get_remb(k, &bps)) {
    rcrate_remb(&f->rate, (u32)u64_min(bps, 0xffffffff), 1000000);
  }
}

static void fz_blocks(fz_state* f, const rtcp_pkt* k) {
  rtcp_rb rb;
  for (usz i = 0; rtcp_get_rb(k, i, &rb); i++) {
    rctfrc_in in = {
        .iv      = {rb.max_seq & 0xffff, rb.fraction, 0},
        .ms      = rb.jitter & 0xffff,
        .size    = rb.lsr & 2047,
        .bps     = rb.dlsr,
        .limited = (int)(i & 1)};
    rcrate_rtt(&f->rate, rb.lsr);
    rcrate_interval(&f->rate, &in);
  }
}

/* Our own reports, walked and read again. */
static void fz_say(fz_state* f) {
  u8          b[1200];
  wired_obuf  o  = {.p = b, .cap = sizeof b};
  usz         at = 0, off = 0;
  rtcp_cc_log copy = f->log;
  rtcp_pkt    k;
  rtcp_tcc_rd r;
  (void)rtcp_put_ccfb(&o, 1, f->now, 0, &copy, 1, &at);
  (void)rtcp_put_tcc(&o, 1, 2, &f->log, &f->count);
  while (rtcp_next(wired_span_of(b, o.len), &off, &k)) {
    if (k.count == RTCP_FMT_TCC && !rtcp_tcc_open(&k, &r)) {
      abort();
    }
  }
  if (off != o.len) {
    abort();
  }
}

static void fz_packet(fz_state* f, const uint8_t* p, size_t n) {
  u8*      b   = malloc(n);
  usz      off = 0;
  rtcp_pkt k;
  if (!b) {
    abort();
  }
  memcpy(b, p, n);
  while (rtcp_next(wired_span_of(b, n), &off, &k)) {
    fz_tcc(f, &k);
    fz_ccfb(f, &k);
    fz_remb(f, &k);
    fz_blocks(f, &k);
    fz_rate_ok(f);
  }
  free(b);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz_state f = {.now = 1000000};
  rcrate_init(&f.rate);
  while (size > 1) {
    size_t n = 4 * (size_t)data[0];
    n        = n < size - 1 ? n : size - 1;
    f.now += 1 + (data[0] & 0x7f);
    if (n) {
      fz_packet(&f, data + 1, n);
      fz_say(&f);
    }
    rcrate_sent(&f.rate, f.now);
    rcrate_tick(&f.rate, f.now + data[0]);
    fz_rate_ok(&f);
    data += n + 1;
    size -= n + 1;
  }
  return 0;
}
