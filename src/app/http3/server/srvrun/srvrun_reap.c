#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

static int srvrun_unrecorded(
    const srvrun_conn* c, const wired_sent_slice* e, u64 lo, u64 hi);
static void srvrun_ackstep_unrecorded(
    srvrun_conn* c, const wired_sendsess* sess, u64 lo, u64 hi);
static void srvrun_sess_ack_note(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi);
static void srvrun_cc_range(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi);
static void srvrun_loss_span_add(
    srvrun_loss_span* s, const wired_sendsess_lost_slice* l);
static int srvrun_sess_ackable(int in_use, const wired_sendsess* sess);
static int srvrun_sess_losable(const srvrun_wtsend* w);

/* A slice of sess [lo, hi] acks whose packet the full sent-packet record
 * refused (sentmeta_on_sent), so srvrun_ackstep_scan cannot see it.
 * shortcut: a lost slice the full requeue (requeue_n >= SENDSESS_REQUEUE_CAP)
 * could not take stays in flight while its record is reclaimed, so a late
 * ACK of it is noted here as one slice; rare and bounded, so left as is.
 * shortcut: newly counts slices, so a packet carrying several (only while
 * the record is full) over-counts the ECN lower bound -- stricter, could
 * fail a valid report; count per pn if the record ever fills in practice. */
static int srvrun_unrecorded(
    const srvrun_conn* c, const wired_sent_slice* e, u64 lo, u64 hi) {
  return wired_sendsess_covered(e, lo, hi) &&
         sentmeta_find(&c->l.path[SRVLOOP_ACK_SLOT].sent, e->pn) ==
             SENTMETA_CAP;
}

/* srvrun_ackstep_note for those packets by their slices, the rest of the
 * packet being unknown. More packets can be in flight than SENTMETA_CAP
 * (every send session logs WIRED_SENDSESS_LOG), and without this slow
 * start would stop growing there. */
static void srvrun_ackstep_unrecorded(
    srvrun_conn* c, const wired_sendsess* sess, u64 lo, u64 hi) {
  for (usz i = 0; i < sess->log_hi; i++) {
    const wired_sent_slice* e = &sess->log[i];
    if (srvrun_unrecorded(c, e, lo, hi)) {
      srvrun_ackstep_note(&c->pth[SRVLOOP_ACK_SLOT], e->sent_ms, e->sl.len);
    }
  }
}

/* The PMTU and step inputs of sess's packets [lo, hi] acked (the RTT
 * sample is per ACK frame, srvrun_rec_on_acks). */
static void srvrun_sess_ack_note(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi) {
  u64 newest = 0;
  usz bytes;
  if (lo > hi) {
    return;
  }
  bytes = wired_sendsess_peek_ack(sess, lo, hi, &newest);
  srvrun_pmtu_note_ack(
      &c->pth[SRVLOOP_ACK_SLOT], bytes, srvrun_range_hits(sess, lo, hi), hi);
  srvrun_ackstep_unrecorded(c, sess, lo, hi);
}

/* RFC 9000 9.4: packets sent before the congestion controller and RTT
 * estimator were reset for a new path (below cc_from_pn) are acknowledged
 * but feed neither. A range is broadcast to every session, most of which
 * sent none of its packets, so only one that hits sess's own log is
 * applied. */
static void srvrun_cc_range(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi) {
  wired_sendsess_ack_requeued(sess, lo, hi); /* RFC 9000 13.3 */
  if (!srvrun_range_hits(sess, lo, hi)) {
    return;
  }
  srvrun_sess_ack_note(
      c, sess, u64_max(lo, c->pth[SRVLOOP_ACK_SLOT].mig.cc_from_pn), hi);
  wired_sendsess_ack(sess, lo, hi);
}

static void srvrun_loss_span_add(
    srvrun_loss_span* s, const wired_sendsess_lost_slice* l) {
  s->newest_ms = u64_max(s->newest_ms, l->sent_ms);
  s->oldest_ms = u64_min(s->oldest_ms, l->sent_ms);
  s->lo_pn     = u64_min(s->lo_pn, l->pn);
  s->hi_pn     = u64_max(s->hi_pn, l->pn);
}

/* Threshold pass over sess's log: requeue losses, log each lost packet. The
 * congestion-window shrink (cc_on_loss) is applied once per step by
 * the caller (srvrun_feed_acks), not here, so a loss on several concurrent
 * responses in the same step still only shrinks the connection's one
 * window once. span accumulates the declared losses' extent
 * (srvrun_loss_span). */
usz srvrun_reap_losses(
    const srvrun_cfg*  cfg,
    const srvrun_conn* c,
    int                slot,
    wired_sendsess*    sess,
    u64                stream_id,
    u64                now_ms,
    srvrun_loss_span*  span) {
  wired_sendsess_lost_slice lost[WIRED_SENDSESS_LOG];
  const srvrun_pth*         p = &c->pth[slot];
  usz                       n;
  /* nothing in flight, nothing to lose: this runs for every in-use session
   * on every received packet, most of them idle */
  if (!wired_sendsess_inflight(sess)) {
    return 0;
  }
  n = wired_sendsess_detect_lost(
      sess, p->largest_acked, now_ms, srvrun_loss_delay_us(p), lost,
      WIRED_SENDSESS_LOG);
  srvrun_qlog_lost(cfg, c, now_ms, stream_id, lost, n);
  for (usz i = 0; i < n; i++) {
    srvrun_loss_span_add(span, &lost[i]);
    span->big += (usz)srvrun_pmtu_big_lost(p, &lost[i]);
  }
  return n;
}

/* 1 while an ACK range can do anything for an in-use session: it has a
 * slice in flight or a requeued one whose first copy may be acknowledged.
 * Without either srvrun_cc_range finds nothing, and most sessions of a
 * standing connection are in that state on every received ACK. */
static int srvrun_sess_ackable(int in_use, const wired_sendsess* sess) {
  return in_use && (sess->inflight_n | sess->requeue_n) != 0;
}

/* Ack/cc accounting for one range on every in-use wtsend session. Loss
 * reaping deliberately does NOT happen here -- see srvrun_feed_acks. */
void srvrun_ack_range_wt(srvrun_conn* c, u64 lo, u64 hi) {
  for (u64 b = srvrun_wtsend_maybe(c); b; b &= b - 1) {
    srvrun_wtsend* w = &c->wtsend[bits_ctz64(b)];
    if (srvrun_sess_ackable(w->in_use, &w->sess)) {
      srvrun_cc_range(c, &w->sess, lo, hi);
    }
  }
}

/* The resp[] half of the ACK-range broadcast, mirroring the wtsend loop. */
void srvrun_ack_range_resps(srvrun_conn* c, u64 lo, u64 hi) {
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    if (srvrun_sess_ackable(c->resp[i].in_use, &c->resp[i].sess)) {
      srvrun_cc_range(c, &c->resp[i].sess, lo, hi);
    }
  }
}

static int srvrun_sess_losable(const srvrun_wtsend* w) {
  return w->in_use && w->sess.inflight_n;
}

/* One loss pass over every in-use wtsend session against the connection's
 * ONE largest_acked (RFC 9002 6.1.1); the slot's stream_id is only for the
 * loss records' qlog attribution (RFC 9000 19.8). A session with nothing
 * in flight has nothing to lose (srvrun_reap_losses), so it is not called.
 */
usz srvrun_reap_losses_wt(
    const srvrun_cfg* cfg,
    srvrun_conn*      c,
    int               slot,
    u64               now_ms,
    srvrun_loss_span* span) {
  usz lost = 0;
  for (u64 b = srvrun_wtsend_maybe(c); b; b &= b - 1) {
    srvrun_wtsend* w = &c->wtsend[bits_ctz64(b)];
    if (srvrun_sess_losable(w)) {
      lost += srvrun_reap_losses(
          cfg, c, slot, &w->sess, w->stream_id, now_ms, span);
    }
  }
  return lost;
}
