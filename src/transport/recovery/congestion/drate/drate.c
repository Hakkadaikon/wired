#include "transport/recovery/congestion/drate/drate.h"

#include "common/bytes/util/num.h"

#define DRATE_NONE (~(u64)0)

void drate_init(drate* d, u64 now_us) {
  *d = (drate){
      .delivered_us  = now_us,
      .first_sent_us = now_us,
      .min_rtt_us    = DRATE_NONE,
      .start_us      = now_us};
}

/* The 64-bit value whose low half is low, at most 2^32 - 1 before cur. */
static u64 drate_widen(u64 cur, u32 low) { return cur - (u32)((u32)cur - low); }

void drate_on_sent(
    drate* d, u64 now_us, u64 inflight_before, u32 bytes, drate_snap* out) {
  if (inflight_before == 0) {
    d->first_sent_us = d->delivered_us = now_us;
  }
  *out = (drate_snap){
      .delivered     = (u32)d->delivered,
      .lost          = (u32)d->lost,
      .delivered_us  = (u32)d->delivered_us,
      .first_sent_us = (u32)d->first_sent_us,
      .sent_us       = (u32)now_us,
      .tx_inflight =
          ((u32)(inflight_before + bytes + 1) & ~1u) | (d->app_limited != 0)};
}

void drate_begin(drate_sample* rs) {
  *rs = (drate_sample){.rtt_us = DRATE_NONE};
}

/* C.first_send_time follows the newest packet of the step. Not before
 * start_us: a packet older than the sampler is no start of an interval. */
static void drate_advance(drate* d, drate_sample* rs, u64 sent_us) {
  rs->last_sent_us = u64_max(rs->last_sent_us, sent_us);
  d->first_sent_us = u64_max(rs->last_sent_us, d->start_us);
}

static void drate_deliver(drate* d, drate_sample* rs, u64 bytes, u64 now_us) {
  d->delivered += bytes;
  d->delivered_us = now_us;
  rs->newly_acked += bytes;
}

/* 1 if the counter cur never stood at low: it would have been below 0. */
static int drate_never(u64 cur, u32 low) { return (u32)((u32)cur - low) > cur; }

/* 1 if p was taken before drate_init, from counters that are gone. The time
 * alone misses a packet sent in the microsecond of drate_init. */
static int drate_foreign(const drate* d, const drate_snap* p, u64 now_us) {
  return drate_widen(now_us, p->delivered_us) < d->start_us ||
         drate_never(d->delivered, p->delivered) ||
         drate_never(d->lost, p->lost);
}

/* IsNewestPacket: on one path packet numbers rise with the send time, so
 * the number alone orders the packets. */
static int drate_newest(const drate_sample* rs, u64 pn) {
  return !rs->has_data || pn > rs->last_pn;
}

static void drate_take(
    const drate* d, drate_sample* rs, u64 pn, const drate_snap* p) {
  u64 now             = d->delivered_us;
  rs->has_data        = 1;
  rs->last_pn         = pn;
  rs->app_limited     = (int)(p->tx_inflight & 1);
  rs->tx_inflight     = p->tx_inflight & ~1u;
  rs->prior_delivered = drate_widen(d->delivered, p->delivered);
  rs->prior_lost      = drate_widen(d->lost, p->lost);
  rs->send_elapsed_us = (u32)(p->sent_us - p->first_sent_us);
  rs->ack_elapsed_us  = now - drate_widen(now, p->delivered_us);
  rs->rtt_us          = now - drate_widen(now, p->sent_us);
}

void drate_on_acked(
    drate*            d,
    drate_sample*     rs,
    u64               pn,
    u32               bytes,
    const drate_snap* p,
    u64               now_us) {
  drate_deliver(d, rs, bytes, now_us);
  if (drate_foreign(d, p, now_us)) {
    return;
  }
  drate_advance(d, rs, drate_widen(now_us, p->sent_us));
  if (drate_newest(rs, pn)) {
    drate_take(d, rs, pn, p);
  }
}

void drate_on_acked_bare(
    drate* d, drate_sample* rs, u64 bytes, u64 sent_us, u64 now_us) {
  drate_deliver(d, rs, bytes, now_us);
  drate_advance(d, rs, sent_us);
}

void drate_on_lost(drate* d, u64 bytes) { d->lost += bytes; }

/* Clear the app-limited mark once the bubble is ACKed and gone. */
static void drate_unlimit(drate* d) {
  if (d->delivered > d->app_limited) {
    d->app_limited = 0;
  }
}

/* 0 when interval is below the lowest RTT (no reliable sample) or 0. */
static u64 drate_rate(u64 delivered, u64 interval, u64 min_rtt_us) {
  if (interval < u64_max(min_rtt_us, 1)) {
    return 0;
  }
  return delivered * 1000000 / interval;
}

/* Bare bytes sent after the newest snapshot count in delivered, so the send
 * interval has to reach their send time too. delivered_us is still the time
 * of this step: minus the RTT it is the newest snapshot's send time. */
static u64 drate_tail(const drate* d, const drate_sample* rs) {
  return rs->last_sent_us - (d->delivered_us - rs->rtt_us);
}

void drate_finish(drate* d, drate_sample* rs) {
  drate_unlimit(d);
  if (!rs->has_data) {
    return;
  }
  rs->send_elapsed_us += drate_tail(d, rs);
  /* A real snapshot always passes the min_rtt check in drate_rate: its
   * delivered_us <= sent_us, so ack_elapsed_us >= rtt_us >= min_rtt_us. */
  d->min_rtt_us = u64_min(d->min_rtt_us, rs->rtt_us);
  rs->delivered = d->delivered - rs->prior_delivered;
  rs->lost      = d->lost - rs->prior_lost;
  rs->rate      = drate_rate(
      rs->delivered, u64_max(rs->send_elapsed_us, rs->ack_elapsed_us),
      d->min_rtt_us);
}

void drate_mark_limited(drate* d, u64 inflight) {
  d->app_limited = u64_max(d->delivered + inflight, 1);
}
