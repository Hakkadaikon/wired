#include "app/http3/server/srvrun/srvrun_impl.h"

static void srvrun_persistent_check(
    srvrun_conn* c, int slot, const srvrun_loss_span* s, u64 largest_before);
static int srvrun_loss_counts(
    const srvrun_pth* p, usz lost, const srvrun_loss_span* s);
static void srvrun_start_done_resp(
    const srvrun_step_ctx* ctx, int slot, u8 done_i);
static void srvrun_start_held_resp(const srvrun_step_ctx* ctx, int slot, u8 i);
static int  srvrun_held_due(const srvrun_conn* c);

/* RFC 9002 7.6.2/5.2: on persistent congestion collapse cwnd to the
 * minimum window and reset min_rtt to the newest sample. */
static void srvrun_persistent_check(
    srvrun_conn* c, int slot, const srvrun_loss_span* s, u64 largest_before) {
  srvrun_pth* p = &c->pth[slot];
  if (!srvrun_loss_unbroken(&c->l.path[slot], s, largest_before)) {
    return;
  }
  if (!srvrun_loss_long(c, slot, s)) {
    return;
  }
  cc_on_persistent(&p->cc);
  rtt_on_persistent(&p->rtt, p->latest_rtt_ms * 1000);
}

/* How many of sess's own in-flight log entries [lo, hi] covers, regardless
 * of byte length -- wired_sendsess_peek_ack's own bytes==0 return (a
 * bare-FIN round's synthetic 0-byte slice, srvrun_pump_wt_fin_ only) must
 * not be mistaken for "nothing of ours was hit" the way it legitimately is
 * for a resp[]/wtsend slot with no in-flight data at all: a 0-byte slice
 * still needs its own wired_sendsess_ack, or its log entry never clears
 * and the slot never reaps (wired_sendsess_done keeps seeing it as pending
 * forever). The count also feeds the PMTU big-ACK check
 * (srvrun_pmtu_note_ack). */
u64 srvrun_range_hits(const wired_sendsess* sess, u64 lo, u64 hi) {
  u64 n = 0;
  for (usz i = 0; i < sess->log_hi; i++) {
    n += (u64)wired_sendsess_covered(&sess->log[i], lo, hi);
  }
  return n;
}

/* RFC 9000 9.4: losses only among packets sent before the congestion
 * controller was reset for a new path do not shrink it. */
static int srvrun_loss_counts(
    const srvrun_pth* p, usz lost, const srvrun_loss_span* s) {
  return lost && s->hi_pn >= p->mig.cc_from_pn;
}

/* What the step acknowledged of the packets sent on slot. */
static void srvrun_feed_acks_slot(
    const srvrun_step_ctx* ctx,
    const srvrun_cfg*      cfg,
    srvrun_conn*           c,
    int                    slot) {
  const srvloop_path* p              = &c->l.path[slot];
  srvrun_pth*         h              = &c->pth[slot];
  u64                 largest_before = h->largest_acked;
  h->ackstep                         = (srvrun_ackstep){0};
  srvrun_reconfirm_on_acks(c, p);
  for (usz i = 0; i < p->ack_n; i++) {
    srvrun_feed_ack_range(c, p->ack_lo[i], p->ack_hi[i]);
  }
  srvrun_ackstep_scan(c, slot, ctx->now_ms); /* before the record drops them */
  srvrun_rec_on_acks(c, slot, ctx->now_ms);
  srvrun_feed_ecn(h, p, largest_before, ctx->now_ms);
  /* RFC 9002 A.7: lost packets are removed before OnPacketsAcked */
  srvrun_loss_pass(cfg, c, slot, ctx->now_ms, largest_before);
  srvrun_ackstep_grow(h, ctx->now_ms);
}

/* Slot 0 also gets its loss pass in a step without an ACK; the other paths
 * leave that to their loss timers. */
void srvrun_feed_acks(
    const srvrun_step_ctx* ctx, const srvrun_cfg* cfg, srvrun_conn* c) {
  srvrun_feed_acks_slot(ctx, cfg, c, 0);
  for (int i = 1; i < srvloop_path_n(&c->l); i++) {
    if (c->l.path[i].ack_n) {
      srvrun_feed_acks_slot(ctx, cfg, c, i);
    }
  }
}

/* RFC 9002 A.10 + OnPacketsLost for the packets of path slot: the pass after an
 * ACK step or a loss timer expiry (largest_before = the largest acknowledged
 * before the step, or the current one when no ACK arrived). */
void srvrun_loss_pass(
    const srvrun_cfg* cfg,
    srvrun_conn*      c,
    int               slot,
    u64               now_ms,
    u64               largest_before) {
  srvrun_loss_span span = SRVRUN_LOSS_SPAN0;
  usz              lost = srvrun_reap_losses_all(cfg, c, slot, now_ms, &span);
  lost += srvrun_mp_away_reap(c, slot, &span);
  srvrun_pmtu_feed_losses(c, slot, span.big);
  srvrun_rec_detect(c, slot, now_ms);
  /* RFC 9002 7.3.1/7.3.2: cwnd shrinks once per recovery period, gated on
   * the lost packet's SEND time -- passing now here instead re-shrank the
   * window on every loss of a packet sent before the current period began,
   * pinning cwnd at CC_MIN_WINDOW under sustained light loss. */
  if (!srvrun_loss_counts(&c->pth[slot], lost, &span)) {
    return;
  }
  cc_on_loss(&c->pth[slot].cc, span.newest_ms, now_ms);
  srvrun_persistent_check(c, slot, &span, largest_before);
}

/* Send c's pending DATAGRAM (if any) using a scratch wired_obuf on the stack,
 * the same shape srvrun_send_pending_datagram expects. */
void srvrun_pump_datagram(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  u8         out[1500];
  wired_obuf ob  = obuf_of(out, sizeof out);
  u8         txp = c->l.txp;
  if (!c->dg_pending || srvrun_mp_held(c)) {
    return;
  }
  c->l.txp = (u8)srvrun_mp_data_slot(c);
  srvrun_send_pending_datagram(ctx->cfg, c, &ob);
  c->l.txp = txp;
}

/* The packet of a CONNECT that opened a session may hold what follows its
 * HEADERS, up to the session's end, and no other need come. The end is a reset
 * too if one came while the CONNECT was not answered yet. */
static void srvrun_wt_rx_opened(
    const srvrun_cfg* cfg, srvrun_conn* c, u64 stream_id) {
  int sidx = srvrun_wt_slot_by_connect_id(c, stream_id);
  if (sidx < 0) {
    return;
  }
  if (srvrun_peer_reset_seen(c, stream_id)) {
    srvrun_wt_peer_end(cfg, c, sidx);
  } else {
    srvrun_wt_rx_capsules_one(cfg, c, sidx);
  }
}

/* Mirror one completed request into l->req/req_stream_id and start its
 * response -- the mirror is the single-request interface srvrun_start_resp
 * reads, re-pointed here per completion so each of a step's requests is
 * answered with ITS OWN decode, not just the last one dispatch mirrored. */
static void srvrun_start_done_resp(
    const srvrun_step_ctx* ctx, int slot, u8 done_i) {
  srvrun_conn*                     c  = &ctx->st->conns[slot];
  const wired_srvloop_stream_slot* sl = &c->l.streams[done_i];
  c->l.req                            = sl->req;
  c->l.req_stream_id                  = sl->stream_id;
  srvrun_start_resp(ctx, slot);
  /* the response may have freed sl */
  srvrun_wt_rx_opened(ctx->cfg, c, c->l.req_stream_id);
}

/* 1 iff request slot i still holds the stream its held bit was set for. */
int srvrun_held_still(const srvrun_conn* c, u8 i) {
  return c->l.streams[i].in_use &&
         c->l.streams[i].stream_id == c->wt_held_id[i];
}

/* Process held request slot i once: clear its bit, then dispatch it like a
 * request that just completed -- unless the slot was released and reused
 * meanwhile (srvrun_held_still), when the bit is simply dropped. */
static void srvrun_start_held_resp(const srvrun_step_ctx* ctx, int slot, u8 i) {
  srvrun_conn* c   = &ctx->st->conns[slot];
  u64          bit = (u64)1 << i;
  if (!(c->wt_held_mask & bit)) {
    return;
  }
  c->wt_held_mask &= ~bit;
  if (srvrun_held_still(c, i)) {
    srvrun_start_done_resp(ctx, slot, i);
  }
}

/* WTH3-009/042: once the client's SETTINGS have arrived, every CONNECT held
 * before them (srvrun_wt_hold) is processed exactly once. */
/* A held CONNECT exists and the SETTINGS it waited for are in. */
static int srvrun_held_due(const srvrun_conn* c) {
  return c->wt_held_mask != 0 && srvrun_wt_settings_ready(c);
}

void srvrun_start_held_resps(const srvrun_step_ctx* ctx, int slot) {
  if (!srvrun_held_due(&ctx->st->conns[slot])) {
    return; /* nothing held: the usual case on every received packet */
  }
  for (u8 i = 0; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    srvrun_start_held_resp(ctx, slot, i);
  }
}

/* Start a response for every request that completed this step (RFC 9000
 * 2.2: a datagram may complete several request streams at once). A resent
 * request completes again (RFC 9000 13.3); its slot is free, and names no
 * stream, if the same packet acknowledged the last of the response. */
void srvrun_start_done_resps(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  for (usz i = 0; i < c->l.done_n; i++) {
    if (c->l.streams[c->l.done_slots[i]].in_use) {
      srvrun_start_done_resp(ctx, slot, c->l.done_slots[i]);
    }
  }
}
