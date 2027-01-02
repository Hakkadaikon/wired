#include "app/webrtc/ice/icelite_impl.h"
#include "common/bytes/util/bytes.h"

/* The selected and the pending pair. */

int icelite_pair_is(const icelite_pair* p, const rtcaddr* from) {
  return p->gen && rtcaddr_eq(&p->addr, from);
}

int icelite_pair_live(const icelite_pair* p, u64 now_ms) {
  return p->gen && now_ms < p->heard_ms + ICELITE_CONSENT_MS;
}

void icelite_hear(icelite_pair* p, u64 now_ms, const rtcaddr* from) {
  if (icelite_pair_is(p, from) && icelite_pair_live(p, now_ms)) {
    p->heard_ms = now_ms;
  }
}

static int icelite_pair_get(const icelite_pair* p, rtcaddr* out) {
  if (!p->gen) {
    return 0;
  }
  *out = p->addr;
  return 1;
}

int icelite_selected(const icelite* a, rtcaddr* out) {
  return icelite_pair_get(&a->sel, out);
}

int icelite_pending(const icelite* a, rtcaddr* out) {
  return icelite_pair_get(&a->pend, out);
}

int icelite_consent(const icelite* a, u64 now_ms) {
  return icelite_pair_live(&a->sel, now_ms);
}

/* Under the current credentials that completes a restart. */
void icelite_select(icelite* a, const icelite_pair* p) {
  a->sel      = *p;
  a->alive_ms = p->heard_ms;
  a->used_ms  = p->heard_ms;
  a->pend.gen = 0;
  if (a->sel.gen == a->cur.gen) {
    bytes_wipe(&a->old, sizeof a->old);
  }
}

/* p ranks below the selected pair of the same session, which is in use. */
static int icelite_outranked(const icelite* a, const icelite_pair* p) {
  int lower = (a->sel.gen == p->gen) & (p->prio < a->sel.prio);
  return lower && p->heard_ms < a->used_ms + ICELITE_QUIET_MS;
}

static unsigned icelite_propose(icelite* a, const icelite_pair* p) {
  int again = icelite_pair_is(&a->pend, &p->addr);
  if (!icelite_path_want(a, p)) {
    a->pend.gen = 0;
    return 0;
  }
  a->pend = *p;
  return !again * ICELITE_SELECTED;
}

/* One that is pending already may have been so without a nomination. */
static int icelite_waits(const icelite* a, const icelite_pair* p) {
  return !icelite_pair_is(&a->pend, &p->addr) && icelite_outranked(a, p);
}

/* The first nomination, and one of the selected address, need no proof. */
static unsigned icelite_named(icelite* a, const icelite_pair* p) {
  int first = !a->sel.gen;
  if (first || icelite_pair_is(&a->sel, &p->addr)) {
    icelite_select(a, p);
    return first * ICELITE_SELECTED;
  }
  return icelite_propose(a, p);
}

/* RFC 8445 9: the old credentials only keep the old pair going. */
static int icelite_barred(const icelite* a, const icelite_pair* p) {
  return !icelite_pair_is(&a->sel, &p->addr) &&
         (p->gen != a->cur.gen || icelite_waits(a, p));
}

unsigned icelite_nominate(icelite* a, const icelite_pair* p) {
  return icelite_barred(a, p) ? 0 : icelite_named(a, p);
}

/* ---- without a nomination ---- */

void icelite_spoke(icelite* a, u64 now_ms, const rtcaddr* from) {
  if (!icelite_pair_is(&a->sel, from)) {
    return;
  }
  a->alive_ms = now_ms;
  if (a->pend.plain) {
    a->pend.gen = 0;
  }
}

void icelite_alive(icelite* a, u64 now_ms) {
  a->used_ms = now_ms;
  icelite_spoke(a, now_ms, &a->sel.addr);
}

static int icelite_quiet(const icelite* a, u64 now_ms) {
  return a->sel.gen && now_ms >= a->alive_ms + ICELITE_QUIET_MS;
}

unsigned icelite_roam(icelite* a, const icelite_pair* p) {
  if (a->pend.gen || !icelite_quiet(a, p->heard_ms)) {
    return 0;
  }
  return icelite_nominate(a, p);
}
