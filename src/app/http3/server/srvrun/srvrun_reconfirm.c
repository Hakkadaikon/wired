#include "app/http3/server/srvrun/srvrun_impl.h"

static void srvrun_note_dcid(
    srvrun_conn* c, wired_mspan dg, const srvrun_rxmark* mark);
static int  srvrun_leads_handshake(wired_mspan dg);
static void srvrun_reconfirm(const srvrun_step_ctx* ctx, srvrun_conn* c);
static usz  srvrun_seal_boot_probe(srvrun_conn* c, u8* out, usz cap);

/* Remember the server ID of a packet this step actually opened. */
static void srvrun_note_dcid(
    srvrun_conn* c, wired_mspan dg, const srvrun_rxmark* mark) {
  if (!srvrun_rx_app_adv(mark, &c->l) || !srvrun_dcid_room(c, dg)) {
    return;
  }
  bytes_memcpy(c->pth[c->l.rxp].rx_dcid, dg.p + 1, c->s.sdrv.iscid_len);
}

/* The arrival path's own part of srvrun_path_step, with that path as the send
 * path: a PATH_RESPONSE counts only on the path it was asked on (RFC 10069
 * 3.1). */
static void srvrun_path_arrival(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    wired_mspan            dg,
    const srvrun_rxmark*   mark) {
  int kept;
  c->l.txp = c->l.rxp;
  srvrun_apply_path_response(ctx->cfg, c);
  kept = srvrun_dcid_kept(c, dg);
  if (srvrun_rebind_due(ctx, c)) {
    srvrun_path_switch(ctx, c, kept);
  }
  srvrun_path_probe(ctx, c, kept);
  srvrun_note_dcid(c, dg, mark);
  srvrun_path_sweep(ctx->cfg, c);
}

/* RFC 9000 9: this step's path work, after decrypt and dedup and before
 * any other send of the step, so its ACK and data already use the new
 * path: peer IDs, path validation, the send-path decision, then answers to
 * the peer's PATH_CHALLENGEs. A step with no arrival address (ctx->peer 0)
 * has none. */
void srvrun_path_step(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    wired_mspan            dg,
    const srvrun_rxmark*   mark) {
  int live;
  if (!ctx->peer) {
    return;
  }
  live = srvrun_mp_on_packet(ctx, c, dg.n, mark);
  srvrun_mp_tx_default(c, 1);
  srvrun_path_take_cids(ctx->cfg, c);
  srvrun_path_take_retires(ctx, c);
  if (live) {
    srvrun_path_arrival(ctx, c, dg, mark);
  }
  srvrun_mp_tx_default(c, 1);
  srvrun_path_retire(ctx->cfg, c);
}

/* 1 if dg leads with a long-header Handshake packet -- readable without any
 * keys. The type comes from the Version's own type bits (RFC 9000 17.2,
 * RFC 9369 3.2), never from the QUIC Bit: this server advertises
 * grease_quic_bit, so a client may send it as 0 (RFC 9287 3). */
static int srvrun_leads_handshake(wired_mspan dg) {
  return dg.n >= 5 &&
         packet_long_type(dg.p[0], be_get_be32(dg.p + 1)) == PT_HANDSHAKE;
}

/* RFC 9000 19.20: a confirmed connection receiving a Handshake-space probe
 * means the client never got the one-time confirmation datagram (it would
 * have dropped its Handshake keys otherwise) -- replay the cached
 * confirmation so HANDSHAKE_DONE still reaches it. Without this, one lost
 * confirmation datagram left the client PTO-retransmitting its Finished
 * until its own idle timeout (observed live under the interop runner's 30%
 * loss profile). */
static void srvrun_reconfirm(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  u8         out[sizeof c->l.confirm_frames + 64]; /* + short header and tag */
  wired_obuf ob           = obuf_of(out, sizeof out);
  wired_srvloop_conn conn = {&c->l, &c->s};
  if (srvrun_mp_held(c) || !wired_srvloop_reconfirm(&conn, &ob)) {
    return;
  }
  srvrun_send(
      ctx->cfg, c, wired_span_of(ob.p, ob.len), "confirmation resent\n");
}

/* RFC 9000 13.3: HANDSHAKE_DONE is retransmitted until acknowledged --
 * confirmed, and the latest packet carrying it (its frames cached) not yet
 * acknowledged. */
static int srvrun_reconfirm_owed(const srvrun_conn* c) {
  return wired_server_is_confirmed(&c->s) && c->l.ackst.hs_done_pn1 != 0 &&
         c->l.confirm_frames_len != 0;
}

/* RFC 9002 6.2: the replay is paced like a probe -- at most once per PTO
 * period (reconfirm_at_ms), so header-only datagrams cannot draw a stream
 * of replays toward the validated path. */
static int srvrun_reconfirm_due(
    const srvrun_step_ctx* ctx, const srvrun_conn* c, wired_mspan dg) {
  return srvrun_reconfirm_owed(c) && srvrun_leads_handshake(dg) &&
         ctx->now_ms >= c->l.ackst.reconfirm_at_ms;
}

/* RFC 9002 6.2.1: each re-send doubles the wait to the next, on its own
 * count (reconfirm_n, capped at SRVRUN_PTO_MAX): the receive path runs
 * before the PTO timer, so a peer streaming header-only datagrams would
 * draw every re-send before pto_count ever rose. */
static void srvrun_reconfirm_paced(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvloop_ackst* a = &c->l.ackst;
  a->reconfirm_at_ms =
      ctx->now_ms + srvrun_pto_deadline_ms(c, c->l.txp, a->reconfirm_n);
  a->reconfirm_n = (int)u64_min((u64)a->reconfirm_n + 1, SRVRUN_PTO_MAX);
  srvrun_reconfirm(ctx, c);
}

void srvrun_reconfirm_on_hs_probe(
    const srvrun_step_ctx* ctx, srvrun_conn* c, wired_mspan dg) {
  if (srvrun_reconfirm_due(ctx, c, dg)) {
    srvrun_reconfirm_paced(ctx, c);
  }
}

int srvrun_reconfirm_probe(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  if (!srvrun_reconfirm_owed(c)) {
    return 0;
  }
  srvrun_reconfirm_paced(ctx, c);
  return 1;
}

/* key's packet is not in the sent-packet record of the path it left on, or
 * that path does not answer. */
static int srvrun_key_unrecorded(const srvrun_conn* c, u64 key) {
  int slot = pnkey_slot(key);
  return c->pth[slot].skipped ||
         sentmeta_find(&c->l.path[slot].sent, key) == SENTMETA_CAP;
}

int srvrun_reconfirm_lost(const srvrun_conn* c) {
  return c->up && srvrun_reconfirm_owed(c) &&
         srvrun_key_unrecorded(c, c->l.ackst.hs_done_pn1 - 1);
}

/* RFC 9002 7.5 exempts only probes from the congestion window, and the
 * resend after a declared loss is not one. A stream reset since the last
 * resync still counts in the cached bytes in flight.
 * shortcut: the gate asks for room for a full-size packet, so a backlog of
 * small DATAGRAMs alone can delay the resend; ask for the confirmation's own
 * size if that shows. */
static void srvrun_reconfirm_if_room(
    const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvrun_acct_resync(c);
  if (srvrun_cwnd_has_room(c)) {
    srvrun_reconfirm_paced(ctx, c);
  }
}

void srvrun_reconfirm_slot(const srvrun_step_ctx* ctx, int slot) {
  srvrun_conn* c = &ctx->st->conns[slot];
  if (ctx->now_ms >= c->l.ackst.reconfirm_at_ms && srvrun_reconfirm_lost(c)) {
    srvrun_reconfirm_if_room(ctx, c);
  }
}

/* RFC 9000 13.3: this step's ACK, for path p, of the latest HANDSHAKE_DONE
 * carrier ends the re-sends (hs_done_pn1 0 names no packet, so it stays 0).
 * shortcut: only the latest copy counts, so an ACK of an older copy is
 * missed; the re-sends still end once a later copy is delivered and acked,
 * and a real client drops its Handshake keys after the first copy, so it
 * stops drawing them anyway. */
void srvrun_reconfirm_on_acks(srvrun_conn* c, const srvloop_path* p) {
  if (srvrun_pn_acked(p, c->l.ackst.hs_done_pn1 - 1)) {
    c->l.ackst.hs_done_pn1 = 0;
    c->l.ackst.reconfirm_n = 0;
  }
}

/* RFC 9002 6.2.1: a datagram LEADING with a Handshake packet while c still
 * awaits confirmation is the client probing at the Handshake level -- it
 * demonstrably holds Handshake keys yet its handshake has not advanced, so
 * part of the cached flight is missing on its side. Replay the unacknowledged
 * part now (antiamp-gated) instead of waiting out the boot PTO's
 * exponential backoff: five straight losses of a resumption flight's
 * EE+Finished datagram once pushed the next backoff replay past a neqo
 * client's idle timeout while its once-per-second probes went unanswered.
 * booting is the PRE-step state: a probe whose own processing just
 * confirmed the handshake (or tore the slot down) needs no replay --
 * srvrun_boot_hs_armed re-checks the POST-step state, and with every
 * Handshake packet acknowledged there is nothing to replay (a PING in its
 * place would answer each client ACK with a packet it must ACK again).
 * The probe's own Handshake packet must have been processed this step and
 * be ack-eliciting (hs_eliciting, RFC 9000 12.3 / RFC 9002 6.2.4): a
 * genuine probe always opens, while a header alone needs no key -- once
 * the address is validated no 3x limit bounds the replay, so an unopened
 * header would be an amplifier -- and an ACK-only packet is no probe:
 * answering it drew a probe -> ACK -> replay cycle each RTT. The boot
 * probe budget (SRVRUN_BOOT_PTO_MAX) bounds the replays too. */
static int srvrun_hs_probe_genuine(
    const srvrun_conn* c, int booting, int hs_eliciting) {
  return booting && hs_eliciting && c->boot_pto_count < SRVRUN_BOOT_PTO_MAX;
}

/* RFC 9002 6.2.4: a probe answer is itself a probe -- at most
 * SRVRUN_BOOT_PROBE_DGRAMS datagrams (srvrun_boot_hs_pto_probe), and no
 * sooner than SRVRUN_BOOT_RESEND_CAP_MS after the last Handshake send, so a
 * burst of client probes draws one answer per window. */
static int srvrun_hs_probe_ready(
    const srvrun_conn* c, wired_mspan dg, u64 now_ms) {
  return srvrun_boot_hs_armed(c) && srvrun_leads_handshake(dg) &&
         now_ms >=
             c->boot_sent_ms[SRVRUN_BOOT_SP_HS] + SRVRUN_BOOT_RESEND_CAP_MS;
}

int srvrun_hs_probe_pending(
    const srvrun_conn* c,
    int                booting,
    wired_mspan        dg,
    int                hs_eliciting,
    u64                now_ms) {
  return srvrun_hs_probe_genuine(c, booting, hs_eliciting) &&
         srvrun_hs_probe_ready(c, dg, now_ms);
}

/* RFC 9002 6.2.4 while c awaits its peer's Finished with proof the peer
 * already finished (peer_at_onertt): replaying the cached flight is pure
 * waste -- every replay reuses its packet numbers, so a peer that has the
 * flight discards them all as duplicates and hears NOTHING (its idle timer
 * keeps running down), while each ~2KB replay burns the antiamp budget.
 * Both starved a live quiche connection to death: four replays exhausted
 * the 3x budget in under two seconds, the server then sat silent, and the
 * client idled out before its own (loss-inflated) Finished retransmission
 * timer fired. Send a minimal fresh 1-RTT PING instead: a NEW packet
 * number the peer actually processes -- resetting its idle timer and
 * eliciting an ack -- at a fraction of the budget, until the peer's own
 * timer redelivers the lost Finished. */
/* Seal one fresh 1-RTT PING for a peer that provably finished. The server
 * 1-RTT send keys are a 0.5-RTT derivation away (available since the
 * flight went out, wired_server_early_send_keys); the peer holds its 1-RTT
 * keys already, so this is the one packet it is guaranteed to process. */
static usz srvrun_seal_boot_probe(srvrun_conn* c, u8* out, usz cap) {
  static const u8       ping = 0x01; /* RFC 9000 19.2 */
  wired_obuf            ob   = obuf_of(out, cap);
  wired_srvloop_send_in sin  = {
      srvloop_tx_dcid(&c->l),
      srvloop_take_pn(&c->l),
      -1,
      wired_span_of(&ping, 1),
      0,
      0,
      0,
      0};
  if (!wired_server_early_send_keys(&c->s)) {
    return 0;
  }
  if (!srvloop_send_onertt_rec(&c->l, &c->s, &sin, &ob)) {
    return 0;
  }
  return ob.len;
}

int srvrun_send_boot_probe(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  u8  out[128];
  usz n = srvrun_seal_boot_probe(c, out, sizeof out);
  if (n == 0 || srvrun_boot_gate_blocks(c, 0, n)) {
    return 0;
  }
  srvrun_boot_send(ctx->cfg, c, wired_span_of(out, n), "boot keepalive sent\n");
  c->boot_sent_ms[SRVRUN_BOOT_SP_HS] = ctx->now_ms;
  c->boot_pto_count                  = 0;
  return 1;
}
