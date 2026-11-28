#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_reset_after(
    const srvrun_conn* c, const srvrun_rxmark* mark, wired_mspan dg);

/* srvrun_rst_retry for a live slot. A kept control packet still unACKed
 * after its whole resend budget gets the same answer as unACKed stream data
 * (srvrun_pto_slot): the peer stopped answering, so the connection is torn
 * down rather than left with the frame silently forgotten. A slot that
 * went down drops its entries with everything else. */
void srvrun_rst_retry_slot(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (c->up && !srvrun_rst_retry(ctx->cfg, c, ctx->now_ms)) {
    srvrun_log_close(
        "conn dropped: control resend budget exhausted", wired_span_of(0, 0));
    srvrun_free_slot(ctx->cfg, ctx->st, slot);
  }
}

/* The counterpart to srvrun_rst_retry_slot for the three WT app-callback
 * latches (srvrun_wt_app_pending's own doc): a poll-timeout tick, not only
 * a packet the peer happens to send, must also flush them, since the app
 * can call wired_server_wt_close_session/wt_drain_session/wt_stream_reset
 * from a tick/on_step hook with no packet of that peer's own in flight. A
 * session flow-control raise the CONNECT stream's send slot refused goes
 * out here too (srvrun_wtfc_flush): its client may wait for credit without
 * sending anything. */
void srvrun_wt_app_pending_slot(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (!c->up) {
    return;
  }
  srvrun_flush_wt_drain(c);
  srvrun_drain_wt_close_pending(ctx->cfg, c);
  srvrun_drain_wt_stream_reset(ctx->cfg, c);
  srvrun_wtfc_flush(c);
}

/* Flush one slot's queued broadcast DATAGRAM (if any) on a poll-loop tick --
 * the counterpart to srvrun_pto_slot for dg_pending, since a receive-only
 * peer (e.g. a WebTransport client that only listens) never runs
 * srvrun_sess_on_step's own srvrun_pump_datagram call on its own. */
void srvrun_dg_slot(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (c->up) {
    srvrun_pump_datagram(ctx, c);
  }
}

/* RFC 9000 10.3.1: nothing in dg decrypted, and it ends in a peer reset
 * token. */
static int srvrun_reset_after(
    const srvrun_conn* c, const srvrun_rxmark* mark, wired_mspan dg) {
  return !srvrun_rx_app_adv(mark, &c->l) && srvrun_peer_reset_hit(c, dg);
}

/* One live step; a peer CONNECTION_CLOSE observed by the loop frees the slot
 * afterward (RFC 9000 10.2.2: the connection is done, its state discarded). */
void srvrun_step_and_reap(
    const srvrun_step_ctx* ctx, int slot, wired_mspan dg) {
  srvrun_conn*  c    = &ctx->st->conns[slot];
  srvrun_rxmark mark = srvrun_rx_mark(&c->l);
  srvrun_on_step(ctx, c, dg);
  if (srvrun_reset_after(c, &mark, dg)) {
    srvrun_peer_reset_drain(ctx, slot);
    return;
  }
  if (srvrun_reap_peer_closed(ctx, slot)) {
    return;
  }
  srvrun_sess_on_step(ctx, slot);
}

/* RFC 9000 10.2.2: a slot that saw a peer CONNECTION_CLOSE is done -- its
 * state is discarded and its scid kept as a ghost so the draining period's
 * stragglers draw nothing. 1 iff slot was reaped. */
int srvrun_reap_peer_closed(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (!c->l.peer_closed) {
    return 0;
  }
  srvrun_log_close_alert(
      "conn closed by peer (CONNECTION_CLOSE)", c->l.peer_close_code);
  srvrun_note_ghost(ctx, c); /* swallow its closing-period stragglers */
  srvrun_free_slot(ctx->cfg, ctx->st, slot);
  return 1;
}

/* Drive one received datagram against its resolved slot: a new Initial
 * (re)opens the connection, any other datagram steps the live loop. */
/* Drive one cold-start feeding: a pending boot keeps its claim (and its
 * accumulator) for the next datagram; success or failure settles the slot. */
/* RFC 9000 13.2.1 while the ClientHello is still incomplete: ack the
 * Initial packets that did arrive, so a client whose missing piece keeps
 * getting dropped hears the server is alive instead of dying on its own
 * handshake idle timer. That ack is the slot's first packet, which makes
 * the client switch its DCID to our scid (RFC 9000 7.2) -- rekey the
 * routing entry and admit the new DCID into the accumulator before the
 * switched retransmits arrive. The antiamp gate still bounds the send. */
void srvrun_boot_partial_ack(const srvrun_step_ctx* ctx, int slot) {
  u8           out[1400];
  srvrun_conn* c    = &ctx->st->conns[slot];
  wired_span   scid = wired_span_of(c->scid, ctx->cfg->id->scid_len);
  usz          n = wired_srvboot_partial_ack(&c->boot, scid, out, sizeof out);
  if (n == 0) {
    return;
  }
  if (srvrun_boot_gate_blocks(c, 0, n)) {
    return;
  }
  /* The routing entry stays keyed on the ODCID: pre-switch retransmits
   * still arrive under it, and rekeying here let them claim a COMPETING
   * slot whose flight carried a different initial_source_connection_id
   * (observed live: quic-go closed with TRANSPORT_PARAMETER_ERROR).
   * Post-switch datagrams route via srvrun_find_boot_scid instead. */
  wired_srvboot_acc_allow(&c->boot, scid);
  srvrun_boot_send(
      ctx->cfg, c, wired_span_of(out, n), "partial ClientHello acked\n");
}
