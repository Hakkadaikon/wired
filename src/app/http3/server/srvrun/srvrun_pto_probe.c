#include "app/http3/server/srvrun/srvrun_impl.h"

/* RFC 9002 A.8-A.9 for the 1-RTT space on a poll tick: the PTO mode of the
 * loss-detection timer (srvrun_loss_timer.c has the other one). */

static int srvrun_rec_elicits(const sentmeta_pkt* p);
static int srvrun_pto_space_ok(const srvrun_conn* c, int slot);
static int srvrun_sess_new_data(
    const srvrun_conn* c, const wired_sendsess* sess, u64 credit);
static void srvrun_pto_sess(
    const srvrun_conn* c, wired_sendsess* sess, u64 credit, int in_use);
static void srvrun_pto_requeue_all(srvrun_conn* c);
static void srvrun_pto_ping(const srvrun_step_ctx* ctx, srvrun_conn* c);
static void srvrun_pto_no_data(const srvrun_step_ctx* ctx, srvrun_conn* c);
static void srvrun_pto_probe(const srvrun_step_ctx* ctx, int slot);
static void srvrun_pto_send(const srvrun_step_ctx* ctx, int slot, int p);
static void srvrun_pto_path(const srvrun_step_ctx* ctx, int slot, int p);

static int srvrun_rec_elicits(const sentmeta_pkt* p) {
  return p->used && p->ack_eliciting;
}

/* RFC 9002 A.8: 1 while some ack-eliciting 1-RTT packet in the record is
 * neither acknowledged nor declared lost. */
int srvrun_rec_eliciting(const srvrun_conn* c, int slot) {
  const sentmeta* m = &c->l.path[slot].sent;
  for (usz i = sentmeta_next(m, 0); i < SENTMETA_CAP;
       i     = sentmeta_next(m, i + 1)) {
    if (srvrun_rec_elicits(&m->pkts[i])) {
      return 1;
    }
  }
  return 0;
}

/* RFC 9002 6.2.1: no Application Data PTO before the handshake is
 * confirmed, and none while the loss timer is armed (A.8). */
static int srvrun_pto_space_ok(const srvrun_conn* c, int slot) {
  return c->up && wired_server_is_confirmed(&c->s) &&
         !c->pth[slot].loss_time_us;
}

/* RFC 9000 8.2: a path being validated carries nothing but its PATH_CHALLENGE,
 * which has a timer of its own. */
static int srvrun_pto_path_ok(const srvrun_conn* c, int slot) {
  return c->mp.slot[slot].st != MPATH_VALIDATING &&
         srvrun_pto_space_ok(c, slot);
}

/* Something sent on slot waits for an ACK: in the record, or only in the count
 * of what left the path or in a send log, which hold more packets. */
static int srvrun_pto_unacked(const srvrun_conn* c, int slot) {
  return c->pth[slot].away_n || srvrun_rec_eliciting(c, slot) ||
         srvrun_slices_on(c, slot);
}

/* RFC 9002 A.8: the 1-RTT PTO is armed while an ack-eliciting packet --
 * STREAM, control frame or DATAGRAM (RFC 9221 5.2) -- is unacknowledged. */
int srvrun_pto_armed(const srvrun_conn* c, int slot) {
  return srvrun_pto_path_ok(c, slot) && srvrun_pto_unacked(c, slot);
}

/* A.8 GetPtoTimeAndSpace: due at time_of_last_ack_eliciting_packet + PTO
 * scaled by 2^pto_count, so every ack-eliciting send restarts it (6.2.1). */
u64 srvrun_pto_at_ms(const srvrun_conn* c, int slot) {
  const srvloop_path* p = &c->l.path[slot];
  return p->last_elicit_ms + srvrun_pto_deadline_ms(c, slot, p->pto_count);
}

/* The time is compared first: it is almost never up, and the armed test
 * walks the sent-packet record and the send sessions. A path that validates
 * repeats its PATH_CHALLENGE instead (srvrun_path_resend). */
int srvrun_pto_fire_due(const srvrun_conn* c, int slot, u64 now_ms) {
  return now_ms >= srvrun_pto_at_ms(c, slot) &&
         c->mp.slot[slot].st != MPATH_VALIDATING && srvrun_pto_armed(c, slot);
}

/* 1 when sess can carry new data in a probe (srvrun_can_send_new without
 * the congestion window, RFC 9002 7.5). */
static int srvrun_sess_new_data(
    const srvrun_conn* c, const wired_sendsess* sess, u64 credit) {
  return !wired_sendq_all_sent(&sess->q) &&
         srvrun_sess_flow_room(c, sess, credit);
}

/* RFC 9002 6.2.4: probe with new data when sess has some; else queue
 * copies of its oldest in-flight slices (they stay in flight, 6.2). */
static void srvrun_pto_sess(
    const srvrun_conn* c, wired_sendsess* sess, u64 credit, int in_use) {
  if (in_use && !srvrun_sess_new_data(c, sess, credit)) {
    (void)wired_sendsess_pto_probe(sess, c->l.txp);
  }
}

static void srvrun_pto_requeue_all(srvrun_conn* c) {
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    srvrun_pto_sess(
        c, &c->resp[i].sess, c->resp[i].stream_credit, c->resp[i].in_use);
  }
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    srvrun_pto_sess(
        c, &c->wtsend[i].sess, c->wtsend[i].stream_credit, c->wtsend[i].in_use);
  }
}

/* RFC 9002 6.2.4: a single PING. */
static void srvrun_pto_ping(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  u8         pl[MIN_INITIAL_DATAGRAM];
  u8         out[1500];
  wired_obuf ob  = obuf_of(out, sizeof out);
  usz        pln = srvrun_path_payload(pl, 0, 0, 0, 1);
  wired_span d   = srvloop_tx_dcid(&c->l);
  if (srvrun_seal_path_payload(c, d, pl, pln, 0, &ob)) {
    srvrun_send(ctx->cfg, c, wired_span_of(out, ob.len), "PTO PING sent\n");
  }
}

/* No stream data to send: the confirmation if it is still unacknowledged, else
 * a PING. */
static void srvrun_pto_no_data(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  if (!srvrun_reconfirm_probe(ctx, c)) {
    srvrun_pto_ping(ctx, c);
  }
}

/* RFC 9002 A.9 PTO mode: up to two ack-eliciting packets past cwnd and
 * pacing (7.5) -- new data, else retransmitted data, else
 * srvrun_pto_no_data. */
static void srvrun_pto_probe(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn*  c = &ctx->st->conns[slot];
  srvloop_path* p = &c->l.path[c->l.txp];
  p->probe_n      = SRVRUN_PTO_PROBES;
  c->mp_probing   = c->mp.n > 1;
  srvrun_pto_requeue_all(c);
  srvrun_pump_sess(ctx, slot);
  if (p->probe_n == SRVRUN_PTO_PROBES) {
    srvrun_pto_no_data(ctx, c);
  }
  p->probe_n    = 0;
  c->mp_probing = 0;
}

/* The probe of path p leaves on p itself; a skipped path gets no data. */
static void srvrun_pto_send(const srvrun_step_ctx* ctx, int slot, int p) {
  srvrun_conn* c = &ctx->st->conns[slot];
  c->l.txp       = (u8)p;
  if (c->pth[p].skipped) {
    srvrun_pto_ping(ctx, c);
    return;
  }
  srvrun_pto_probe(ctx, slot);
}

/* The budget is the path's: a silent peer stopped acknowledging all of it, not
 * one stream. With the only open path the connection ends. */
static void srvrun_pto_spent(const srvrun_step_ctx* ctx, int slot, int p) {
  if (srvrun_mp_spent(ctx->cfg, &ctx->st->conns[slot], p)) {
    return;
  }
  srvrun_log_close("conn dropped: probe budget exhausted", wired_span_of(0, 0));
  srvrun_free_slot(ctx->cfg, ctx->st, slot);
}

static int srvrun_pto_over(const srvrun_conn* c, int p) {
  return c->l.path[p].pto_count >= SRVRUN_PTO_MAX || srvrun_mp_silent(c, p);
}

/* The PTO of path p. */
static void srvrun_pto_path(const srvrun_step_ctx* ctx, int slot, int p) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (!srvrun_pto_fire_due(c, p, ctx->now_ms)) {
    return;
  }
  if (srvrun_pto_over(c, p)) {
    srvrun_pto_spent(ctx, slot, p);
    return;
  }
  c->l.path[p].pto_count++;
  srvrun_mp_note_pto(c, p, ctx->now_ms);
  srvrun_pto_send(ctx, slot, p);
}

/* A slot the budget freed is down, so no later path of it is due. */
void srvrun_pto_slot(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  c->l.now_ms    = ctx->now_ms; /* the probe's sends record it */
  for (int p = srvrun_pth_next(c, 0); p < c->mp.n;
       p     = srvrun_pth_next(c, p + 1)) {
    srvrun_pto_path(ctx, slot, p);
  }
  srvrun_mp_tx_default(c, 0);
}

/* A poll tick pumps every slot with a send session active, PTO due or not:
 * stream data the app queued from another connection's callback (a MoQT
 * hub's push when a publisher leaves) has no packet of this peer's own to
 * carry it out. Like srvrun_send_pass, it yields to an overdue ring entry
 * so the pacer refills for it before the step's ring drain (RFC 9221 5.1;
 * the PTO and loss-timer probes stay ungated, RFC 9002 6.2). A stream the
 * app reset since the last packet no longer holds the DATAGRAMs back. */
void srvrun_send_tick_slot(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (c->up) {
    srvrun_reap_resps(ctx, c, slot); /* the live source has no traffic to wake
                                      * it */
  }
  if (!srvrun_has_outbound(c)) {
    srvrun_stream_served(c);
    return;
  }
  if (!srvrun_dgring_overdue(ctx, slot)) {
    srvrun_pump_sess(ctx, slot);
  }
}
