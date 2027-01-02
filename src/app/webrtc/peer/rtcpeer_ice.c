#include "app/webrtc/peer/rtcpeer_impl.h"
#include "app/webrtc/stun/stun.h"

/* STUN: which peer a datagram is for, and the address media goes to. */

/* Error replies per peer. A browser with right credentials gets none; the
 * success replies need no limit, they are no longer than what asked for
 * them and only the browser can ask. */
#define RTCPEER_ERRS_PER_S 10
#define RTCPEER_ERRS_BURST 20

static int rtcpeer_muted(rtcpeer* p, wired_span reply) {
  int mute =
      stun_type(reply) != STUN_BINDING_SUCCESS &&
      !tokbucket_take(
          &p->g.errs, p->r->now_ms, RTCPEER_ERRS_PER_S, RTCPEER_ERRS_BURST);
  p->r->counts.stun_muted += (u64)mute;
  return mute;
}

static void rtcpeer_reply(rtcpeer* p, const rtcaddr* from, wired_span reply) {
  if (!rtcpeer_muted(p, reply)) {
    rtcpeer_put(p, from, RTCPEER_Q_CTL, reply);
  }
}

/* What was measured on the old path does not count, and a flight that waits
 * for an answer goes out again. */
static void rtcpeer_moved(rtcpeer* p) {
  p->g.rtt_ms = 0;
  dtls_new_path(&p->g.dtls, p->g.ice.rtt_ms);
  rtcpeer_data_moved(p);
  rtcpeer_cc_moved(p);
}

/* The address receives: DTLS may send what it has (RFC 9147 5.1), with the
 * round trip for its timer (5.8.2). */
static void rtcpeer_proven(rtcpeer* p, const rtcaddr* was) {
  if (!rtcpeer_selects(p, was)) {
    rtcpeer_moved(p);
  }
  p->g.rtt_ms   = p->g.ice.rtt_ms ? p->g.ice.rtt_ms : p->g.rtt_ms;
  p->g.there_ms = p->r->now_ms;
  rtcpeer_dtls_path(p);
}

/* The first nomination selects at once: DTLS sends at most three times what
 * it got before the browser has answered the check or its flight (RFC 9147
 * 5.1). Every later address has to answer a path check first (icelite.h), or a
 * browser could take the flight at its own address, nominate another's and come
 * up on that one. */
void rtcpeer_probe(rtcpeer* p) {
  u8         b[ICELITE_OUT_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  rtcaddr    to;
  if (icelite_probe(&p->g.ice, p->r->now_ms, &to, &o)) {
    rtcpeer_put(p, &to, RTCPEER_Q_CTL, wired_span_of(b, o.len));
  }
}

static void rtcpeer_check(rtcpeer* p, const rtcaddr* from, wired_span dg) {
  u8         b[ICELITE_OUT_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  if (icelite_on_stun(&p->g.ice, p->r->now_ms, from, dg, &o) & ICELITE_REPLY) {
    rtcpeer_reply(p, from, wired_span_of(b, o.len));
  }
  rtcpeer_probe(p);
}

static void rtcpeer_asked(rtcpeer* p, const rtcaddr* from, wired_span dg) {
  if (rtcpeer_begin(p)) {
    rtcpeer_check(p, from, dg);
  }
  rtcpeer_end(p);
}

static int rtcpeer_owns(const rtcpeer* p, wired_span ufrag) {
  return p->used && icelite_owns(&p->g.ice, ufrag);
}

/* A request names its peer. One for nobody gets no answer: it would tell
 * strangers that a server listens here. */
static void rtcpeer_on_request(
    wired_rtc* r, const rtcaddr* from, wired_span dg, wired_span ufrag) {
  for (usz i = 0; i < r->n; i++) {
    if (rtcpeer_owns(&r->slots[i], ufrag)) {
      rtcpeer_asked(&r->slots[i], from, dg);
      return;
    }
  }
  r->counts.stray++;
}

static void rtcpeer_answered(rtcpeer* p, const rtcaddr* from, wired_span dg) {
  rtcaddr was = {0};
  (void)icelite_selected(&p->g.ice, &was);
  if (rtcpeer_begin(p) &&
      icelite_on_answer(&p->g.ice, p->r->now_ms, from, dg)) {
    rtcpeer_proven(p, &was);
  }
  rtcpeer_end(p);
}

/* A response does not: the transaction tells, which each peer knows. */
static void rtcpeer_on_response(
    wired_rtc* r, const rtcaddr* from, wired_span dg) {
  for (usz i = 0; i < r->n; i++) {
    if (r->slots[i].used) {
      rtcpeer_answered(&r->slots[i], from, dg);
    }
  }
}

void rtcpeer_on_stun(wired_rtc* r, const rtcaddr* from, wired_span dg) {
  wired_span ufrag;
  if (stun_peek_ufrag(dg, &ufrag)) {
    rtcpeer_on_request(r, from, dg, ufrag);
  } else {
    rtcpeer_on_response(r, from, dg);
  }
}

/* While up, what is on its way from an address being checked is not lost. */
static int rtcpeer_pends(const rtcpeer* p, const rtcaddr* from) {
  const icelite* a = &p->g.ice;
  rtcaddr        at;
  return p->r->now_ms < a->path.end_ms && icelite_pending(a, &at) &&
         rtcaddr_eq(&at, from);
}

int rtcpeer_selects(const rtcpeer* p, const rtcaddr* from) {
  rtcaddr at;
  return icelite_selected(&p->g.ice, &at) && rtcaddr_eq(&at, from);
}

int rtcpeer_at(const rtcpeer* p, const rtcaddr* from) {
  return rtcpeer_selects(p, from) || (p->g.up && rtcpeer_pends(p, from));
}

void rtcpeer_spoke(rtcpeer* p, const rtcaddr* from) {
  p->g.there_ms = p->r->now_ms;
  if (rtcpeer_selects(p, from)) {
    icelite_alive(&p->g.ice, p->r->now_ms);
  }
}
