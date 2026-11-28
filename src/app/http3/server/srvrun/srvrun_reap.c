#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

static void srvrun_ecn_note_acked(srvrun_conn* c, u64 hits, u64 newest_ms);
static int  srvrun_cc_unrecorded(
    const srvrun_conn* c, const wired_sent_slice* e, u64 lo, u64 hi);
static void srvrun_cc_unrecorded_ack(
    srvrun_conn* c, const wired_sendsess* sess, u64 lo, u64 hi, u64 now_ms);
static void srvrun_cc_sample(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi, u64 now_ms);
static void srvrun_cc_range(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi, u64 now_ms);
static void srvrun_loss_span_add(
    srvrun_loss_span* s, const wired_sendsess_lost_slice* l);
static int srvrun_sess_ackable(int in_use, const wired_sendsess* sess);
static int srvrun_sess_losable(const srvrun_wtsend* w);

/* Accumulate one range's newly-acked packets into the step's ECN scratch
 * (srvrun_conn.ecn_newly/ecn_sent_ms), before wired_sendsess_ack clears
 * the entries it would count. */
static void srvrun_ecn_note_acked(srvrun_conn* c, u64 hits, u64 newest_ms) {
  c->ecn_newly += hits;
  if (newest_ms > c->ecn_sent_ms) {
    c->ecn_sent_ms = newest_ms;
  }
}

/* A slice of sess [lo, hi] acks that grows cwnd but whose packet the full
 * sent-packet record refused (sentmeta_on_sent), so srvrun_cc_on_acks
 * cannot see it.
 * shortcut: a lost slice the full requeue (requeue_n >= WIRED_SENDSESS_LOG)
 * could not take stays in flight while its record is reclaimed, so a late
 * ACK of it grows cwnd by that one slice here; rare and bounded, so left
 * as is. */
static int srvrun_cc_unrecorded(
    const srvrun_conn* c, const wired_sent_slice* e, u64 lo, u64 hi) {
  return wired_sendsess_covered(e, lo, hi) &&
         !srvrun_cc_recovering(c, e->sent_ms) &&
         sentmeta_find(&c->l.ackst.sent, e->pn) == SENTMETA_CAP;
}

/* RFC 9002 B.5 for those packets: their slices, the rest of the packet
 * being unknown. More packets can be in flight than SENTMETA_CAP (every
 * send session logs WIRED_SENDSESS_LOG), and without this slow start
 * would stop growing there. */
static void srvrun_cc_unrecorded_ack(
    srvrun_conn* c, const wired_sendsess* sess, u64 lo, u64 hi, u64 now_ms) {
  u64 bytes   = 0;
  u64 sent_ms = 0;
  for (usz i = 0; i < sess->log_hi; i++) {
    if (srvrun_cc_unrecorded(c, &sess->log[i], lo, hi)) {
      bytes += sess->log[i].sl.len;
      sent_ms = u64_max(sent_ms, sess->log[i].sent_ms);
    }
  }
  srvrun_cc_grow(c, bytes, sent_ms, now_ms);
}

/* The ECN and congestion inputs of the packets [lo, hi] acked (the RTT
 * sample is per ACK frame, srvrun_rec_on_acks). */
static void srvrun_cc_sample(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi, u64 now_ms) {
  u64 newest = 0;
  u64 hits;
  usz bytes;
  if (lo > hi) {
    return;
  }
  bytes = wired_sendsess_peek_ack(sess, lo, hi, &newest);
  hits  = srvrun_range_hits(sess, lo, hi);
  srvrun_ecn_note_acked(c, hits, newest);
  srvrun_pmtu_note_ack(c, bytes, hits, hi);
  if (bytes) {
    srvrun_hystart_range(c, sess, lo, hi, now_ms);
    srvrun_cc_unrecorded_ack(c, sess, lo, hi, now_ms);
  }
}

/* RFC 9000 9.4: packets sent before the congestion controller and RTT
 * estimator were reset for a new path (below cc_from_pn) are acknowledged
 * but feed neither. */
static void srvrun_cc_range(
    srvrun_conn* c, wired_sendsess* sess, u64 lo, u64 hi, u64 now_ms) {
  wired_sendsess_ack_requeued(sess, lo, hi); /* RFC 9000 13.3 */
  if (!srvrun_range_hits(sess, lo, hi)) {
    return;
  }
  srvrun_cc_sample(c, sess, u64_max(lo, c->mig.cc_from_pn), hi, now_ms);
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
    wired_sendsess*    sess,
    u64                stream_id,
    u64                now_ms,
    srvrun_loss_span*  span) {
  wired_sendsess_lost_slice lost[WIRED_SENDSESS_LOG];
  usz                       n;
  /* nothing in flight, nothing to lose: this runs for every in-use session
   * on every received packet, most of them idle */
  if (!wired_sendsess_inflight(sess)) {
    return 0;
  }
  n = wired_sendsess_detect_lost(
      sess, c->largest_acked, now_ms, srvrun_loss_delay_us(c), lost,
      WIRED_SENDSESS_LOG);
  srvrun_qlog_lost(cfg, c, now_ms, stream_id, lost, n);
  for (usz i = 0; i < n; i++) {
    srvrun_loss_span_add(span, &lost[i]);
    span->big += (usz)srvrun_pmtu_big_lost(c, &lost[i]);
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
void srvrun_ack_range_wt(srvrun_conn* c, u64 lo, u64 hi, u64 now_ms) {
  for (u64 b = srvrun_wtsend_maybe(c); b; b &= b - 1) {
    srvrun_wtsend* w = &c->wtsend[bits_ctz64(b)];
    if (srvrun_sess_ackable(w->in_use, &w->sess)) {
      srvrun_cc_range(c, &w->sess, lo, hi, now_ms);
    }
  }
}

/* The resp[] half of the ACK-range broadcast, mirroring the wtsend loop. */
void srvrun_ack_range_resps(srvrun_conn* c, u64 lo, u64 hi, u64 now_ms) {
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    if (srvrun_sess_ackable(c->resp[i].in_use, &c->resp[i].sess)) {
      srvrun_cc_range(c, &c->resp[i].sess, lo, hi, now_ms);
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
    const srvrun_cfg* cfg, srvrun_conn* c, u64 now_ms, srvrun_loss_span* span) {
  usz lost = 0;
  for (u64 b = srvrun_wtsend_maybe(c); b; b &= b - 1) {
    srvrun_wtsend* w = &c->wtsend[bits_ctz64(b)];
    if (srvrun_sess_losable(w)) {
      lost += srvrun_reap_losses(cfg, c, &w->sess, w->stream_id, now_ms, span);
    }
  }
  return lost;
}
