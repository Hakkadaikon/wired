#include "app/http3/server/srvloop/recv.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

static int  srvrun_any_resp_active(const srvrun_conn* c);
static int  srvrun_any_wtsend_active(const srvrun_conn* c);
static int  srvrun_any_send_active(const srvrun_conn* c);
static int  srvrun_dg_goes_first(const srvrun_step_ctx* ctx, int late);
static void srvrun_send_pass(const srvrun_step_ctx* ctx, int slot);
static void srvrun_ku_space(srvrun_conn* c, u64 now_ms);

/* Datagrams go first: the app asked (datagram_first), or a ring entry of
 * this connection has waited out its bound (late, srvrun_dgring_overdue). */
static int srvrun_dg_goes_first(const srvrun_step_ctx* ctx, int late) {
  return ctx->cfg->env->datagram_first || late;
}

/* RFC 9221 5.1: the app's DATAGRAM-vs-stream priority
 * (wired_srvrun_opt.datagram_first) orders the pass; whichever goes second
 * finds only the window the first left. An overdue ring entry (checked
 * once, before its drain) skips the stream pump, so the pacer refills for it
 * instead of the streams spending every token (RFC 9002 7.7: no burst past
 * the bucket either way). The trailing pump is a no-op once the queue
 * drained ahead of the streams. */
static void srvrun_send_pass(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c    = &ctx->st->conns[slot];
  int          late = srvrun_dgring_overdue(ctx, slot);
  if (srvrun_dg_goes_first(ctx, late)) {
    srvrun_dgring_drain(ctx->cfg, ctx->st, srvrun_step_us(ctx));
    srvrun_pump_datagram(ctx, c);
  }
  if (!late) {
    srvrun_pump_sess(ctx, slot);
  }
  srvrun_pump_datagram(ctx, c);
}

/* What the paths' congestion controllers derive from the clock. */
static void srvrun_cc_tick(srvrun_conn* c, u64 now_ms) {
  for (int i = srvrun_pth_next(c, 0); i < c->mp.n;
       i     = srvrun_pth_next(c, i + 1)) {
    cc_bbr_tick(&c->pth[i].cc, srvrun_bytes_in_flight(c, i), now_ms);
  }
}

/* The send credit the step's frames raised (RFC 9000 19.9-19.11). */
static void srvrun_apply_credits(srvrun_conn* c) {
  srvrun_apply_conn_credit_update(c);
  srvrun_apply_stream_credit_update(c);
  srvrun_apply_uni_limit_update(c);
}

void srvrun_sess_on_step(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (c->closing) {
    return; /* RFC 9000 10.2.1: no response, pump, or ACK */
  }
  srvrun_feed_acks(ctx, ctx->cfg, c);
  srvrun_ku_space(c, ctx->now_ms); /* before this step's sends */
  srvrun_acct_resync(c);
  srvrun_cc_tick(c, ctx->now_ms);
  srvrun_apply_credits(c);
  srvrun_reap_resps(ctx, c, slot);
  srvrun_reap_wtsends(c);
  srvrun_reannounce_stream_limit(ctx->cfg, c, srvrun_stream_limit_base(ctx));
  srvrun_reannounce_uni_stream_limit(ctx->cfg, c);
  srvrun_abort_incomplete_reqs(ctx, slot);
  srvrun_send_continues(ctx, slot);
  srvrun_start_held_resps(ctx, slot);
  srvrun_start_done_resps(ctx, slot);
  if (srvrun_close_on_step_violation(ctx->cfg, c)) {
    return; /* found behind a CONNECT just answered (srvrun_wt_rx_opened) */
  }
  srvrun_wt_credit_poll(ctx->cfg->env, c);
  srvrun_reconfirm_slot(ctx, slot); /* or new data refills the window first */
  srvrun_send_pass(ctx, slot);
  srvrun_flush_deferred_ack(ctx, c);
  srvrun_ku_discard_stale(c, ctx->now_ms);
  srvrun_qlog_metrics(ctx, c);
}

/* 1 if any resp[] slot is in use -- a connection with at least one response
 * still being built or in flight. Asked of every connection in every step,
 * so a table known empty (wtx.resp_idle) is not walked. */
static int srvrun_any_resp_active(const srvrun_conn* c) {
  return !c->wtx.resp_idle && srvrun_any_resp_in_use(c);
}

/* 1 if any WT send slot is in use -- the wtsend side of the same check,
 * over the slots not known free (wtx.send_free). */
static int srvrun_any_wtsend_active(const srvrun_conn* c) {
  for (u64 b = srvrun_wtsend_maybe(c); b; b &= b - 1) {
    if (c->wtsend[bits_ctz64(b)].in_use) {
      return 1;
    }
  }
  return 0;
}

/* 1 if any send session (resp[] or wtsend) is still in flight. */
static int srvrun_any_send_active(const srvrun_conn* c) {
  return srvrun_any_resp_active(c) || srvrun_any_wtsend_active(c);
}

/* 1 while this slot has anything outbound that only a poll-loop tick (not
 * this connection's own next receive) will flush: an in-flight HTTP
 * response or a broadcast DATAGRAM (dg_pending, RFC
 * 9221 5 -- queued by srvrun_broadcast_to_all/srvrun_bcast_drain_self but
 * only ever flushed from srvrun_pump_datagram, which srvrun_sess_on_step
 * reaches only when THIS connection itself next receives something). Used
 * only to decide whether the loop must keep ticking (srvrun_any_waiting);
 * NOT for the PTO probe/teardown decision (srvrun_pto_armed), which reads
 * what was sent and is not acknowledged, not what is still queued. */
int srvrun_has_outbound(const srvrun_conn* c) {
  return c->up && (srvrun_any_send_active(c) || c->dg_pending);
}

/* 1 if c has a boot flight outstanding, awaiting confirm -- true regardless
 * of resp[]/wtsend[] activity (none is possible before confirm anyway).
 * srvrun_boot_pto_slot only ever runs from the same poll-timeout tick this
 * gates below, so without counting it here, a boot-only connection makes
 * srvrun_may_block_unbounded block in recvmmsg forever and the boot PTO
 * timer never gets a chance to fire (RFC 9002 6.2, handshakeloss/
 * handshakecorruption interop). */
int srvrun_has_boot_outbound(const srvrun_conn* c) {
  return srvrun_boot_probe_armed(c) && c->boot_ini_len != 0;
}

/* RFC 9002 6.2: the current PTO duration of path slot in ms, scaled by
 * 2^pto_count backoff. Before any RTT sample exists, fall back to the RFC
 * 9002 6.2.2 kInitialRtt-based default (rtt_init seeds exactly that),
 * so an idle-but-just-opened connection still gets a sane (not zero)
 * deadline. */
u64 srvrun_pto_deadline_ms(const srvrun_conn* c, int slot, int pto_count) {
  const rtt* r   = &c->pth[slot].rtt;
  pto_rtt    rtt = {r->smoothed_rtt, r->rttvar};
  u64 us = pto_duration(rtt, srvrun_peer_max_ack_delay_us(c), (u32)pto_count);
  return us / 1000;
}

/* RFC 10069 2.5: what concerns the connection as a whole (key updates, the
 * closing and idle times) waits for its slowest path. */
u64 srvrun_mp_max_pto_ms(const srvrun_conn* c) {
  u64 m = 0;
  for (int i = srvrun_pth_next(c, 0); i < c->mp.n;
       i     = srvrun_pth_next(c, i + 1)) {
    m = u64_max(m, srvrun_pto_deadline_ms(c, i, 0));
  }
  return m ? m : srvrun_pto_deadline_ms(c, 0, 0);
}

/* RFC 9001 6.5: "SHOULD retain old read keys for no more than three times
 * the PTO" -- once that floor (measured from the rotation this connection's
 * own 1x-PTO deadline calc already knows how to size) has elapsed, drop the
 * retained old generation. A no-op before any rotation (ku_rotated_at_ms
 * stays 0 until the first one, and have_old is 0 until then too). */
void srvrun_ku_discard_stale(srvrun_conn* c, u64 now_ms) {
  u64 floor_ms;
  if (!c->s.ku.have_old) {
    return;
  }
  floor_ms = 3u * srvrun_mp_max_pto_ms(c);
  if (now_ms >= c->ku_rotated_at_ms + floor_ms) {
    srvloop_ku_discard_old(&c->s);
  }
}

/* RFC 9001 6.1: "the lowest packet number sent with each key phase and the
 * highest acknowledged packet number in the 1-RTT space: once the latter is
 * higher than or equal to the former" -- on any path (ku_send_lo_pn stays all
 * ones until a packet of this send generation is sent). A new path sends
 * number 0 first, which largest_acked 0 alone does not acknowledge. */
static int srvrun_ku_acked_on(const srvrun_conn* c, int slot) {
  const srvrun_pth* p = &c->pth[slot];
  return p->any_acked &&
         p->largest_acked >= pnkey_of(slot, c->s.ku_send_lo_pn[slot]);
}

static int srvrun_ku_acked(const srvrun_conn* c) {
  int i = srvrun_pth_next(c, 0);
  while (i < c->mp.n && !srvrun_ku_acked_on(c, i)) {
    i = srvrun_pth_next(c, i + 1);
  }
  return i < c->mp.n;
}

/* The first such ACK of this send generation. */
static int srvrun_ku_first_ack(const srvrun_conn* c) {
  return c->s.ku_acked_gen != c->s.ku_send.generation && srvrun_ku_acked(c);
}

/* RFC 9001 6.5: three PTOs have passed since that ACK. */
static int srvrun_ku_waited(const srvrun_conn* c, u64 now_ms) {
  return c->s.ku_acked_gen == c->s.ku_send.generation &&
         now_ms >= c->s.ku_acked_at_ms + 3u * srvrun_mp_max_pto_ms(c);
}

/* RFC 9001 6.5: "SHOULD wait three times the PTO before initiating a key
 * update after receiving an acknowledgment that confirms that the previous
 * key update was received" -- lifts s.ku_wait, which every send-side
 * rotation (self- or peer-initiated) sets. */
static void srvrun_ku_space(srvrun_conn* c, u64 now_ms) {
  if (srvrun_ku_first_ack(c)) {
    c->s.ku_acked_gen   = c->s.ku_send.generation;
    c->s.ku_acked_at_ms = now_ms;
  }
  if (srvrun_ku_waited(c, now_ms)) {
    c->s.ku_wait = 0;
  }
}
