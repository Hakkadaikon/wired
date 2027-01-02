#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"
#include "common/platform/rng/rng.h"
#include "crypto/symmetric/hash/hash/sha256.h"

/* A new peer from a browser's offer. */

static int rtcpeer_take_ice(rtcpeer* p, const rtcsdp_offer* o) {
  return icelite_init(&p->g.ice) &&
         icelite_set_remote(&p->g.ice, o->ufrag, o->pwd);
}

static int rtcpeer_take_names(rtcpeer* p) {
  static const char hex[] = "0123456789abcdef";
  u8*               s     = p->g.names;
  int               ok    = rng_bytes(s, sizeof p->g.names) &&
                            rng_bytes((u8*)&p->g.sess_id, sizeof p->g.sess_id);
  for (usz i = 0; i < sizeof p->g.names; i++) {
    s[i] = (u8)hex[s[i] & 15];
  }
  return ok;
}

static void rtcpeer_take_offer(rtcpeer* p, const rtcsdp_offer* o) {
  rtcpeer_gen* g = &p->g;
  g->end_ms      = p->r->now_ms + WIRED_RTC_SETUP_MS;
  g->line_n      = o->n;
  g->sctp_port   = o->sctp_port;
  g->max_msg     = o->max_msg;
  g->has_data    = o->sctp_port != 0;
  bytes_memcpy(g->peer_fp, o->fp, sizeof g->peer_fp);
  wired_sha256(o->tls_id.p, o->tls_id.n, g->tls_id);
  rtcpeer_lines(o, g->line);
}

/* RFC 5506 4.2: reduced-size packets only when every section agrees. */
static void rtcpeer_take_rsize(rtcpeer* p, const rtcsdp_offer* o) {
  p->g.rsize = 1;
  for (usz i = 0; i < p->g.line_n; i++) {
    p->g.rsize &= !rtcpeer_is_media(&p->g.line[i]) | (o->m[i].rsize != 0);
  }
}

static int rtcpeer_take_parts(rtcpeer* p, const rtcsdp_offer* o) {
  rtcpeer_take_offer(p, o);
  rtcpeer_take_rsize(p, o);
  rtcpeer_dtls_init(p);
  return rtcpeer_take_ice(p, o) && rtcpeer_take_names(p);
}

static int rtcpeer_take_streams(rtcpeer* p) {
  return rtcpeer_media_init(p) && rtcpeer_data_init(p);
}

static int rtcpeer_take(rtcpeer* p, const rtcsdp_offer* o) {
  bytes_memset(&p->g, 0, sizeof p->g);
  return rtcpeer_take_parts(p, o) && rtcpeer_take_streams(p);
}

/* On failure nothing of the offer stays. */
static int rtcpeer_open(rtcpeer* p, const rtcsdp_offer* o, wired_obuf* answer) {
  if (!rtcpeer_take(p, o) || !rtcpeer_answer(p, o, answer)) {
    rtcpeer_forget(p);
    return 0;
  }
  p->used = 1;
  return 1;
}

static rtcpeer* rtcpeer_free_slot(wired_rtc* r) {
  for (usz i = 0; i < r->n * !r->stopped; i++) {
    if (!r->slots[i].used) {
      return &r->slots[i];
    }
  }
  return 0;
}

/* Peers whose time is over make room first. Only their end runs here, no
 * timer: the call may come from a callback. */
void rtcpeer_sweep(wired_rtc* r, u64 now_ms) {
  r->now_ms = u64_max(r->now_ms, now_ms);
  for (usz i = 0; i < r->n; i++) {
    if (r->slots[i].used) {
      (void)rtcpeer_begin(&r->slots[i]);
      rtcpeer_end(&r->slots[i]);
    }
  }
}

static int rtcpeer_admit(
    wired_rtc* r, const rtcsdp_offer* o, wired_obuf* answer) {
  rtcpeer* p = rtcpeer_free_slot(r);
  return p && rtcpeer_open(p, o, answer) ? (int)rtcpeer_id(p) : -1;
}

int wired_rtc_accept(
    wired_rtc* r, u64 now_ms, wired_span offer, wired_obuf* answer) {
  rtcsdp_offer o;
  int          peer;
  rtcpeer_sweep(r, now_ms);
  peer = rtcsdp_parse_offer(offer, &o) ? rtcpeer_admit(r, &o, answer) : -1;
  r->counts.refused += peer < 0;
  return peer;
}
