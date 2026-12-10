#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/text/text.h"

static int srvrun_close_on_h3(const srvrun_cfg* cfg, srvrun_conn* c);
static int srvrun_close_on_qpack(const srvrun_cfg* cfg, srvrun_conn* c);
static int srvrun_close_on_step_violation_rest(
    const srvrun_cfg* cfg, srvrun_conn* c);
static int srvrun_close_on_hs_or_datagram(
    const srvrun_cfg* cfg, srvrun_conn* c);

/* The second half of srvrun_close_on_step_violation: the H3_FRAME_ERROR
 * latches, then the limits (srvrun_close_on_limits). */
/* RFC 9204 2.1.2 / 4.2 / 6: a latched QPACK violation (a second QPACK
 * stream, a bad encoder instruction, an undecodable section) closes the
 * connection with its own code. */
/* RFC 9114 6.2 / 7.2 / 8.1: a latched control- or critical-stream error
 * (srvloop's h3peer.error, or the h3_control state's own latch) closes the
 * connection with its HTTP/3 code. */
static int srvrun_close_on_h3(const srvrun_cfg* cfg, srvrun_conn* c) {
  static const u8 reason[] = "http/3 control stream error";
  u16 code = c->l.h3peer.error ? c->l.h3peer.error
                               : h3_control_wire_error(c->l.h3peer.ctrl.error);
  if (!code) {
    return 0;
  }
  c->l.h3peer.error      = 0;
  c->l.h3peer.ctrl.error = H3_ERR_NONE;
  srvrun_send_app_close(cfg, c, code, wired_span_of(reason, sizeof reason - 1));
  return 1;
}

static int srvrun_close_on_qpack(const srvrun_cfg* cfg, srvrun_conn* c) {
  static const u8 reason[] = "qpack error";
  u16             code     = c->l.qpack_stream_violation;
  if (!code) {
    return srvrun_close_on_h3(cfg, c);
  }
  c->l.qpack_stream_violation = 0;
  srvrun_send_app_close(cfg, c, code, wired_span_of(reason, sizeof reason - 1));
  return 1;
}

static int srvrun_close_on_step_violation_rest(
    const srvrun_cfg* cfg, srvrun_conn* c) {
  if (srvrun_close_on_frame_error(cfg, c)) {
    return 1;
  }
  if (srvrun_close_on_qpack(cfg, c)) {
    return 1;
  }
  return srvrun_close_on_limits(cfg, c);
}

/* Reason phrases for latched handshake error codes: RFC 9000 7.5
 * CRYPTO_BUFFER_EXCEEDED, RFC 9001 4.1.3 PROTOCOL_VIOLATION, else
 * CRYPTO_ERROR 0x100 + TLS alert (RFC 9001 4.8, RFC 9846 6). */
static const struct {
  u64         code;
  const char* reason;
} srvrun_hs_reasons[] = {
    {ERR_CRYPTO_BUFFER_EXCEEDED, "crypto buffer exceeded"},
    {ERR_PROTOCOL_VIOLATION, "crypto data past an earlier level's end"},
    {ERR_CRYPTO_BASE + 10, "unexpected handshake message"},
    {ERR_CRYPTO_BASE + 42, "bad certificate"},
    {ERR_CRYPTO_BASE + 51, "decrypt error"},
    {ERR_CRYPTO_BASE + 116, "certificate required"},
    /* RFC 9846 6.2: general_error(117). */
    {ERR_CRYPTO_BASE + 117, "general error"},
};

/* The close reason phrase for a latched handshake error code. */
static wired_span srvrun_hs_reason(u64 code) {
  for (usz i = 0; i < sizeof srvrun_hs_reasons / sizeof *srvrun_hs_reasons;
       i++) {
    if (srvrun_hs_reasons[i].code == code) {
      return wired_span_cstr(srvrun_hs_reasons[i].reason);
    }
  }
  return wired_span_cstr("handshake alert");
}

/* RFC 9846 4 / 4.5.3: a handshake message latched an alert (an
 * out-of-order or wrong-level message, a forged client Finished) -- close
 * with that CRYPTO_ERROR (RFC 9001 4.8), CRYPTO_BUFFER_EXCEEDED for a
 * Handshake CRYPTO stream past the buffer (RFC 9000 7.5), or
 * PROTOCOL_VIOLATION for CRYPTO past an earlier level's end (RFC 9001
 * 4.1.3). */
int srvrun_close_on_hs_error(const srvrun_cfg* cfg, srvrun_conn* c) {
  u64 code = wired_server_take_hs_error(&c->s);
  if (!code) {
    return 0;
  }
  srvrun_send_transport_close(cfg, c, code, srvrun_hs_reason(code));
  return 1;
}

static int srvrun_close_on_hs_or_datagram(
    const srvrun_cfg* cfg, srvrun_conn* c) {
  if (srvrun_close_on_hs_error(cfg, c)) {
    return 1;
  }
  if (!c->l.datagram_violation) {
    return 0;
  }
  srvrun_close_on_datagram_violation(cfg, c);
  return 1;
}

int srvrun_close_on_step_violation(const srvrun_cfg* cfg, srvrun_conn* c) {
  if (srvrun_close_on_hs_or_datagram(cfg, c)) {
    return 1;
  }
  if (srvrun_close_on_load(cfg, c)) {
    return 1;
  }
  return srvrun_close_on_step_violation_rest(cfg, c);
}

/* Send this step's sealed reply, if any and if the connection is not
 * draining after a peer CONNECTION_CLOSE (RFC 9000 10.2.2). */
void srvrun_send_step_reply(
    const srvrun_cfg* cfg, srvrun_conn* c, int produced, wired_span out) {
  if (c->l.peer_closed) {
    return;
  }
  if (produced) {
    srvrun_send(cfg, c, out, "1-RTT reply sealed and sent\n");
  }
}

/* RFC 9001 6.3: a rotation just confirmed (ku.generation advanced past what
 * this step last observed) -- record when, so the retained old key's
 * 3x-PTO retention floor (srvrun_ku_discard_stale) has a start line. */
void srvrun_ku_note_rotation(srvrun_conn* c, u64 now_ms) {
  if (c->s.ku.generation == c->ku_seen_gen) {
    return;
  }
  c->ku_seen_gen      = c->s.ku.generation;
  c->ku_rotated_at_ms = now_ms;
}

/* RFC 9114 8.1 / RFC 9000 2.2: refuse every WT bidi stream this step's
 * srvloop pass found no free slot for (wt_refused) -- RESET_STREAM +
 * STOP_SENDING carrying H3_REQUEST_REJECTED ("not processed in any way", so
 * the peer may retry), never a silent drop of data the transport already
 * ACKed. A request queued there (send_done, dispatch_reassemble.c) already had
 * its RESET_STREAM, so it gets the STOP_SENDING alone (srvrun_wt_abort_reset
 * builds nothing for an ended send side). Not a WebTransport application code,
 * so a browser surfaces it as a reset with no application error
 * (draft-ietf-webtrans-http3-15 4.4). */
void srvrun_refuse_wt_streams(const srvrun_cfg* cfg, srvrun_conn* c) {
  for (usz i = 0; i < c->l.wt_refused_n; i++) {
    srvrun_send_wt_busy_reset(
        cfg, c, c->l.wt_refused[i], srvrun_refuse_code(c, H3_REQUEST_REJECTED));
  }
  c->wt_bidi_credit_owed += c->l.wt_refused_n;
  c->l.wt_refused_n = 0;
}

/* RFC 9000 4.6/19.11: one bidi MAX_STREAMS raise for every client WT bidi
 * stream ended since the last one (wt_bidi_credit_owed). Bidi credit is
 * shared with HTTP/3 request streams and starts at the request table's
 * capacity (wired_srvloop_stream_limit); every ended stream of either kind
 * returns exactly one, so streams open at once never exceed that capacity
 * and a WT stream past the WT table is refused, not left unreadable. Then
 * the same for uni (srvrun_grant_wt_uni), for streams that ended after this
 * step's uni offer pass (peer reset, session teardown). */
void srvrun_grant_wt_streams(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  srvrun_grant_streams(
      ctx, c, srvrun_stream_limit_base(ctx), c->wt_bidi_credit_owed);
  c->wt_bidi_credit_owed = 0;
  srvrun_grant_wt_uni(ctx->cfg, c);
}

/* draft-ietf-moq-transport-19 3.1.5 / -22 6.2.2: 1 iff c is a raw-QUIC
 * connection whose handshake is confirmed and whose implicit session does
 * not exist yet (it ends only with the connection: srvrun_raw_close enters
 * the closing state, which no longer steps). */
int srvrun_raw_start_due(const srvrun_conn* c) {
  return srvrun_conn_is_raw(c) && !c->wt_active &&
         wired_server_is_confirmed(&c->s);
}

void srvrun_raw_notify(const srvrun_cfg* cfg, srvrun_conn* c) {
  wired_srvrun_env* e = cfg->env;
  if (e->raw_on_session) {
    e->raw_on_session(e->raw_session_ctx, &c->wt, c->s.sdrv.alpn_tok);
  }
}
