#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"
#include "crypto/symmetric/hash/hash/sha256.h"

/* The table, the handles and the frame every call runs in. */

static void rtcpeer_slot_init(wired_rtc* r, usz i) {
  rtcpeer* p = &r->slots[i];
  p->r       = r;
  p->idx     = (u32)i;
  p->age     = 0;
  p->used    = 0;
  p->busy    = 0;
  p->last    = (rtcpeer_cc_last){0};
}

int wired_rtc_init(
    wired_rtc* r, const wired_rtc_cfg* cfg, wired_rtc_slot* slots, usz n) {
  if (!rtcpeer_cfg_ok(cfg, n)) {
    return 0;
  }
  bytes_memset(r, 0, sizeof *r);
  r->cfg   = *cfg;
  r->slots = slots;
  r->n     = n;
  wired_sha256(cfg->cert.p, cfg->cert.n, r->fp);
  for (usz i = 0; i < n; i++) {
    rtcpeer_slot_init(r, i);
  }
  return 1;
}

/* ---- handles ---- */

/* 2^24 generations of a slot fit a positive int. */
#define RTCPEER_AGES 0xffffffu

usz rtcpeer_id(const rtcpeer* p) {
  return (usz)(p->age & RTCPEER_AGES) * WIRED_RTC_PEERS_MAX + p->idx;
}

static int rtcpeer_runs(const rtcpeer* p) { return p->used && !p->g.ending; }

static int rtcpeer_is(const rtcpeer* p, usz peer) {
  return rtcpeer_runs(p) && rtcpeer_id(p) == peer;
}

rtcpeer* rtcpeer_of(wired_rtc* r, usz peer) {
  usz      i = peer % WIRED_RTC_PEERS_MAX;
  rtcpeer* p = &r->slots[i < r->n ? i : 0];
  return rtcpeer_is(p, peer) ? p : 0;
}

/* ---- deadlines ---- */

static int rtcpeer_late(rtcpeer* p) {
  int late = p->r->now_ms >= p->g.end_ms;
  p->r->counts.timeouts += (u64)late;
  return late;
}

static int rtcpeer_silent(const rtcpeer* p) {
  return p->r->now_ms >= p->g.there_ms + WIRED_RTC_SILENT_MS;
}

/* RFC 7675 5.1: nothing may be sent any more, not even a goodbye. */
static int rtcpeer_lapsed(rtcpeer* p) {
  int lapsed = !icelite_consent(&p->g.ice, p->r->now_ms) | rtcpeer_silent(p);
  p->r->counts.lapsed += (u64)lapsed;
  return lapsed;
}

static int rtcpeer_over(rtcpeer* p) {
  return p->g.up ? rtcpeer_lapsed(p) : rtcpeer_late(p);
}

int rtcpeer_begin(rtcpeer* p) {
  p->busy++;
  if (!p->g.ending && rtcpeer_over(p)) {
    p->g.ending = 1;
  }
  return !p->g.ending;
}

/* An offer was taken, and no callback is running any more. */
static void rtcpeer_catch_up(rtcpeer* p) {
  if (p->g.due && !p->g.ending) {
    rtcpeer_settle(p);
  }
}

static void rtcpeer_last(rtcpeer* p) {
  p->busy++;
  rtcpeer_catch_up(p);
  p->busy--;
  if (p->g.ending) {
    rtcpeer_finish(p);
  }
}

void rtcpeer_end(rtcpeer* p) {
  p->busy--;
  if (!p->busy) {
    rtcpeer_last(p);
  }
}

void rtcpeer_put(rtcpeer* p, const rtcaddr* to, u8 what, wired_span dg) {
  if (rtcpeer_selects(p, to)) {
    p->g.sent_ms = p->r->now_ms;
  }
  p->r->cfg.send(p->r->cfg.send_ctx, to, rtcpeer_dscp(p, what), dg);
}

void rtcpeer_emit(rtcpeer* p, u8 what, wired_span dg) {
  rtcaddr to;
  if (icelite_consent(&p->g.ice, p->r->now_ms) &&
      icelite_selected(&p->g.ice, &to)) {
    rtcpeer_put(p, &to, what, dg);
  }
}

/* ---- tick ---- */

static void (*const rtcpeer_ticks[])(rtcpeer*) = {
    rtcpeer_probe,    rtcpeer_dtls_tick, rtcpeer_data_tick, rtcpeer_rx_tick,
    rtcpeer_key_tick, rtcpeer_rtcp_tick, rtcpeer_cc_tick,   rtcpeer_keepalive};

static void rtcpeer_tick(rtcpeer* p) {
  (void)rtcpeer_begin(p);
  for (usz i = 0; i < sizeof rtcpeer_ticks / sizeof *rtcpeer_ticks; i++) {
    if (!p->g.ending) {
      rtcpeer_ticks[i](p);
    }
  }
  rtcpeer_end(p);
}

/* The clock never goes back: a caller that reads it late only loses time. */
static void rtcpeer_clock(wired_rtc* r, u64 now_ms) {
  r->now_ms = u64_max(r->now_ms, now_ms);
}

void wired_rtc_tick(wired_rtc* r, u64 now_ms) {
  rtcpeer_clock(r, now_ms);
  for (usz i = 0; i < r->n; i++) {
    if (r->slots[i].used) {
      rtcpeer_tick(&r->slots[i]);
    }
  }
}

/* ---- closing ---- */

static void rtcpeer_shut(rtcpeer* p) {
  (void)rtcpeer_begin(p);
  p->g.ending = 1;
  rtcpeer_end(p);
}

void wired_rtc_close(wired_rtc* r, usz peer) {
  rtcpeer* p = rtcpeer_of(r, peer);
  if (p) {
    rtcpeer_shut(p);
  }
}

void wired_rtc_stop(wired_rtc* r, u64 now_ms) {
  rtcpeer_clock(r, now_ms);
  r->stopped = 1;
  for (usz i = 0; i < r->n; i++) {
    if (rtcpeer_runs(&r->slots[i])) {
      rtcpeer_shut(&r->slots[i]);
    }
  }
}
