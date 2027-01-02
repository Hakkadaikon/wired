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

/* Select p. Under the current credentials that completes a restart. */
static void icelite_select(icelite* a, const icelite_pair* p) {
  a->sel      = *p;
  a->pend.gen = 0;
  if (a->sel.gen == a->cur.gen) {
    bytes_wipe(&a->old, sizeof a->old);
  }
}

int icelite_confirm(icelite* a, const rtcaddr* from) {
  if (!icelite_pair_is(&a->pend, from)) {
    return 0;
  }
  icelite_select(a, &a->pend);
  return 1;
}

/* p was announced before, or ranks below the selected pair of the same
 * session (RFC 8445 8.1.1: the highest priority is used). */
static int icelite_no_news(const icelite* a, const icelite_pair* p) {
  int again = icelite_pair_is(&a->pend, &p->addr) && a->pend.gen == p->gen;
  return again | ((a->sel.gen == p->gen) & (p->prio < a->sel.prio));
}

unsigned icelite_nominate(icelite* a, const icelite_pair* p) {
  int first = !a->sel.gen;
  int quiet = icelite_no_news(a, p);
  if (first || icelite_pair_is(&a->sel, &p->addr)) {
    icelite_select(a, p);
    return first * ICELITE_SELECTED;
  }
  a->pend = *p;
  return !quiet * ICELITE_SELECTED;
}
