#include "app/http3/server/srvrun/srvrun_impl.h"

/* RFC 9002 7: the bytes in flight on a path hold its congestion window until
 * they are acknowledged or declared lost. A slice that is sent again on
 * another path because its own is skipped is neither, but its place in the
 * send log is needed for the resend, so the path itself remembers it
 * (srvrun_pth.away). */

static void srvrun_mp_away_add(
    srvrun_pth* p, const wired_sendsess_lost_slice* l) {
  if (!p->away_n) {
    p->away = SRVRUN_LOSS_SPAN0;
  }
  p->away_n++;
  p->away_bytes += l->length;
  srvrun_loss_span_add(p, &p->away, l);
}

void srvrun_mp_away(srvrun_conn* c, int slot, wired_sendsess* s) {
  wired_sendsess_lost_slice l[WIRED_SENDSESS_LOG];
  usz n = wired_sendsess_requeue_slot(s, slot, l, WIRED_SENDSESS_LOG);
  for (usz i = 0; i < n; i++) {
    srvrun_mp_away_add(&c->pth[slot], &l[i]);
  }
}

static void srvrun_mp_away_clear(srvrun_pth* p) {
  p->away_n     = 0;
  p->away_bytes = 0;
}

/* Only the packets [lo, hi] are still missing. The bytes are in proportion,
 * and a path that carried a part gives no evidence of persistent congestion
 * (RFC 9002 7.6.2) or of a black hole (RFC 8899 4.3). */
static void srvrun_mp_away_keep(srvrun_pth* p, u64 lo, u64 hi) {
  srvrun_loss_span* a = &p->away;
  p->away_bytes = p->away_bytes * (hi - lo + 1) / (a->hi_pn - a->lo_pn + 1);
  *a            = (srvrun_loss_span){a->newest_ms, a->newest_ms, lo, hi, 0};
}

/* The first and the last missing packet after an ACK of [lo, hi]. */
static u64 srvrun_mp_away_lo(const srvrun_loss_span* a, u64 lo, u64 hi) {
  return lo <= a->lo_pn ? u64_max(a->lo_pn, hi + 1) : a->lo_pn;
}

static u64 srvrun_mp_away_hi(const srvrun_loss_span* a, u64 lo, u64 hi) {
  return hi >= a->hi_pn ? u64_min(a->hi_pn, lo - 1) : a->hi_pn;
}

/* 1 if the packet number of key was never sent (RFC 9000 21.4). */
static u64 srvrun_mp_away_unsent(const srvloop_path* l, u64 key) {
  u64 pn1 = pnkey_pn(key) + 1;
  usz i   = 0;
  while (i < WIRED_SRVLOOP_PN_SKIPS && l->pn_skipped1[i] != pn1) {
    i++;
  }
  return i < WIRED_SRVLOOP_PN_SKIPS;
}

/* An ACK of [lo, hi] on path l; the ranges of a frame come largest first. Two
 * numbers in a row are never both unsent.
 * shortcut: packets between two holes count as missing although they were
 * acknowledged, so the bytes in flight stay too high until the holes are
 * declared lost. Remember the packets one by one if that shows. */
static void srvrun_mp_away_ack(
    srvrun_pth* p, const srvloop_path* l, u64 lo, u64 hi) {
  u64 from = srvrun_mp_away_lo(&p->away, lo, hi);
  u64 to   = srvrun_mp_away_hi(&p->away, lo, hi);
  to -= srvrun_mp_away_unsent(l, to);
  if (from > to) {
    srvrun_mp_away_clear(p);
    return;
  }
  if (to - from < p->away.hi_pn - p->away.lo_pn) {
    srvrun_mp_away_keep(p, from, to);
  }
}

/* RFC 9002 6.1: a packet sent after all of them was acknowledged. They left at
 * least two PTOs ago, which is past the time threshold. */
static int srvrun_mp_away_lost(const srvrun_pth* p) {
  return p->away_n && p->largest_acked > p->away.hi_pn;
}

static usz srvrun_mp_away_declare(srvrun_pth* p, srvrun_loss_span* span) {
  usz n           = p->away_n;
  span->newest_ms = u64_max(span->newest_ms, p->away.newest_ms);
  span->oldest_ms = u64_min(span->oldest_ms, p->away.oldest_ms);
  span->lo_pn     = u64_min(span->lo_pn, p->away.lo_pn);
  span->hi_pn     = u64_max(span->hi_pn, p->away.hi_pn);
  span->big += p->away.big;
  srvrun_mp_away_clear(p);
  return n;
}

static void srvrun_mp_away_acks(srvrun_pth* p, const srvloop_path* l) {
  for (usz i = 0; p->away_n && i < l->ack_n; i++) {
    srvrun_mp_away_ack(p, l, l->ack_lo[i], l->ack_hi[i]);
  }
}

usz srvrun_mp_away_reap(srvrun_conn* c, int slot, srvrun_loss_span* span) {
  srvrun_pth* p = &c->pth[slot];
  srvrun_mp_away_acks(p, &c->l.path[slot]);
  return srvrun_mp_away_lost(p) ? srvrun_mp_away_declare(p, span) : 0;
}
