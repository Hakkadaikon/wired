#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* A section that is left out, until it goes on with a key frame. */

/* A section that was cut rests before the next key frame, */
#define RTCPEER_CC_REST_MS 1000
/* twice as long when that did not last, up to this. */
#define RTCPEER_CC_REST_MAX_MS 16000
/* How long it must have lasted to start over. */
#define RTCPEER_CC_CALM_MS 20000
/* Delay that a lower rate may add to what waits. In the simulation less
 * drops video that a rate which soon rises again would have brought in time.
 */
#define RTCPEER_CC_SLIP_MS 1000

/* ---- stops ---- */

int rtcpeer_cc_stopped(const rtcpeer* p, usz m) {
  return p->r->now_ms < p->cc.tx[m].stop_ms ||
         rcbreak_open(&p->cc.brk[rtcpeer_cc_kind(p, m)], p->r->now_ms);
}

int rtcpeer_cc_cut(const rtcpeer* p, usz m) { return p->cc.tx[m].cut; }

static int rtcpeer_cc_rests(const rtcpeer* p, usz m) {
  const rtcpeer_cc_tx* t = &p->cc.tx[m];
  return t->cut && p->r->now_ms < t->cut_ms + t->rest_ms;
}

static int rtcpeer_cc_held(const rtcpeer* p, usz m) {
  return rtcpeer_cc_stopped(p, m) || rtcpeer_cc_rests(p, m);
}

int rtcpeer_cc_takes_key(const rtcpeer* p, usz m) {
  return !rtcpeer_cc_held(p, m) && rtcpeer_cc_wait(p) < RTCPEER_CC_LATE_MS;
}

/* It lasted, or it ended although the path was free: the rate was still on
 * its way up. */
static int rtcpeer_cc_calm(const rtcpeer* p, const rtcpeer_cc_tx* t) {
  return p->r->now_ms >= t->cut_ms + t->rest_ms + RTCPEER_CC_CALM_MS ||
         !rcrate_busy_since(&p->cc.rate, t->back_ms);
}

/* The next rest: longer when the last one was not long ago. */
static u32 rtcpeer_cc_rest(const rtcpeer* p, const rtcpeer_cc_tx* t) {
  u64 more = rtcpeer_cc_calm(p, t) ? 0 : 2 * (u64)t->rest_ms;
  return (u32)u64_min(
      u64_max(more, RTCPEER_CC_REST_MS), RTCPEER_CC_REST_MAX_MS);
}

/* Leave out all up to the next key frame. */
int rtcpeer_cc_do_cut(rtcpeer* p, usz m) {
  rtcpeer_cc_tx* t = &p->cc.tx[m];
  if (!t->cut) {
    t->rest_ms = rtcpeer_cc_rest(p, t);
    t->cut_ms  = p->r->now_ms;
    t->cut     = 1;
  }
  p->cc.tight = 1;
  return 0;
}

void rtcpeer_cc_uncut(rtcpeer* p, usz m) {
  if (p->cc.tx[m].cut) {
    p->cc.tx[m].back_ms = p->r->now_ms;
  }
  p->cc.tx[m].cut = 0;
}

/* ---- what waits already ---- */

/* The numbers of the packets that wait go to others: none was protected
 * under them yet, and a gap would only make the browser ask. */
static void rtcpeer_cc_forget(rtcpeer* p, usz m) {
  rtcpeer_cc_tx* t = &p->cc.tx[m];
  rtcpeer_tx*    x = &p->g.tx[m];
  u16            n = (u16)(x->rtp.seq - t->next);
  for (u16 i = 0; x->hist.n && i < n; i++) {
    x->hist.slots[(u16)(t->next + i) % x->hist.n].len = 0;
  }
  x->rtp.seq = t->next;
  x->rtp.packets -= t->q_n;
  x->rtp.octets -= t->q_pay;
  t->skipped -= (u32)n - t->q_n; /* numbers left out among them */
  t->q_n   = 0;
  t->q_oct = t->q_pay = 0;
}

static void rtcpeer_cc_shed_one(rtcpeer* p, usz m) {
  if (p->cc.tx[m].q_n) {
    rtcpeer_cc_forget(p, m);
    (void)rtcpeer_cc_do_cut(p, m);
    p->cc.due_ms = p->r->now_ms + rtcpeer_cc_wait(p);
  }
}

static void rtcpeer_cc_shed_stopped(rtcpeer* p) {
  for (usz i = 0; i < p->g.line_n; i++) {
    if (rtcpeer_cc_stopped(p, i)) {
      rtcpeer_cc_shed_one(p, i);
    }
  }
}

/* The rate fell: the last packet leaves this much later than it was to when it
 * was taken. */
static int rtcpeer_cc_overdue(const rtcpeer* p) {
  u32 wait = rtcpeer_cc_wait(p);
  return wait >= RTCPEER_CC_LATE_MS &&
         p->r->now_ms + wait >= p->cc.due_ms + RTCPEER_CC_SLIP_MS;
}

static usz rtcpeer_cc_longest(const rtcpeer* p) {
  usz most = 0;
  for (usz i = 0; i < p->g.line_n; i++) {
    most = p->cc.tx[i].q_oct > p->cc.tx[most].q_oct ? i : most;
  }
  return most;
}

void rtcpeer_cc_shed(rtcpeer* p) {
  rtcpeer_cc_shed_stopped(p);
  if (rtcpeer_cc_overdue(p)) {
    rtcpeer_cc_shed_one(p, rtcpeer_cc_longest(p));
  }
}
