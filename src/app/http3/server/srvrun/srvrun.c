#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_rx_hs_adv(const srvrun_rxmark* m, const wired_srvloop* l);
static int srvrun_rx_advanced(const srvrun_rxmark* m, const wired_srvloop* l);
static u64 srvrun_rx_pn(const srvrun_rxmark* m, const wired_srvloop* l);

/* RFC 7301 3.2 / draft-ietf-moq-transport-19 3.1: 1 iff c negotiated a
 * raw-QUIC application ALPN (wired_srvboot_id.raw_alpns) -- the one bit
 * every native-QUIC binding transform below keys on (rawq_*). */
int srvrun_conn_is_raw(const srvrun_conn* c) {
  return c->s.sdrv.alpn == SALPN_RAW;
}

/* RFC 8899 4.4 / RFC 9000 14: the Maximum Packet Size c's DPLPMTUD search
 * has validated so far, in stream bytes per packet. pmtu_mps is the acked
 * probe's plaintext at the worst-case 20-byte DCID (srvrun_pmtu_probe_len
 * pads a shorter DCID's probe up to the same wire size), so a slice gets
 * that minus the worst-case STREAM
 * header: header + slice (+ any piggybacked ACK, srvrun_slice_ack_peek)
 * then never outgrows the validated probe's wire size, for any DCID length
 * (the same short header wraps both). Spending pmtu_mps on stream bytes
 * alone overshot every validated probe by the header -- 6 bytes on a
 * 1432-byte PPPoE path, where every full-size packet was then lost and
 * resent at the same size forever. Every send-sizing call site in this
 * file (wired_sendsess_arm's chunk argument, and the cwnd/credit gates that
 * must reserve room for the same chunk they will actually send) goes
 * through this one function instead of pmtu_mps directly, so a
 * srvrun_conn whose pmtu was never pmtu_init'd (validated == 0 --
 * every non-production `srvrun_conn c = {0}` test fixture in this file)
 * falls back to SRVRUN_CHUNK rather than underflowing pmtu_mps's
 * unsigned subtraction. */
static usz srvrun_path_mps(const srvrun_pth* h) {
  const pmtu* p = &h->pmtu;
  return p->validated ? pmtu_mps(p) - SRVRUN_STREAM_HDR_MAX : SRVRUN_CHUNK;
}

/* RFC 10069 5.6: a slice first sent on one path may be sent again on another,
 * so with several paths it has to fit every open one. */
static usz srvrun_mp_chunk(const srvrun_conn* c) {
  usz m = srvrun_path_mps(&c->pth[c->l.txp]);
  for (int i = 0; i < c->mp.n; i++) {
    if (c->mp.slot[i].st == MPATH_OPEN) {
      m = u64_min(m, srvrun_path_mps(&c->pth[i]));
    }
  }
  return m;
}

usz srvrun_mps(const srvrun_conn* c) {
  return c->mp.n > 1 ? srvrun_mp_chunk(c) : srvrun_path_mps(&c->pth[c->l.txp]);
}

/* The largest 1-RTT packet a slice can make: a full chunk, its STREAM
 * header, the short header and the AEAD tag (RFC 9002 7: the unit cwnd
 * must have room for). */
usz srvrun_pkt_max(const srvrun_conn* c) {
  return srvrun_mps(c) + SRVRUN_STREAM_HDR_MAX + PMTU_OVERHEAD;
}

/* The one process-wide instance wired_server_run/wired_server_run_opt drive
 * -- a single-threaded server needs exactly one. wired_srvrun_serve_env lets
 * a caller supply its own instead, for more than one independent loop. */
wired_srvrun_env g_srvrun_env;

void wired_srvrun_env_wt_usage(
    const wired_srvrun_env* env, wired_srvrun_wt_usage* out) {
  *out = env->wt_usage;
}

void wired_server_wt_usage(wired_srvrun_wt_usage* out) {
  wired_srvrun_env_wt_usage(srvrun_caller_env(), out);
}

/* qlog packet_sent, stamped with the loop's clock (srvrun_now_ms; the same
 * ms clock the packet_lost records carry). pn is not tracked at this layer
 * and is logged as 0. group_id is c's slot (srvrun_conn.qlog_slot's doc).
 * No-op when no qlog path is set. */
void srvrun_qlog_sent(const srvrun_cfg* cfg, const srvrun_conn* c, usz bytes) {
  char rec[128];
  usz  n;
  if (!cfg->qlog_path) {
    return;
  }
  n = wired_qlogevent_packet_sent(
      rec, sizeof rec, srvrun_now_ms(cfg), c->qlog_slot, 0, bytes);
  if (n) {
    wired_qlog_append(cfg->qlog_path, wired_span_of((const u8*)rec, n));
  }
}

/* qlog packet_received, stamped like srvrun_qlog_sent (bytes is the whole
 * datagram, matching packet_sent's granularity). No-op without a qlog path.
 */
void srvrun_qlog_recv(
    const srvrun_cfg* cfg, const srvrun_conn* c, u64 pn, usz bytes) {
  char rec[128];
  usz  n;
  if (!cfg->qlog_path) {
    return;
  }
  n = wired_qlogevent_packet_received(
      rec, sizeof rec, srvrun_now_ms(cfg), c->qlog_slot, pn, bytes);
  if (n) {
    wired_qlog_append(cfg->qlog_path, wired_span_of((const u8*)rec, n));
  }
}

/* qlog stream_frame_sent (RFC 9000 19.8): every STREAM frame this connection
 * sends, fired unconditionally including retransmits -- how many times an
 * offset range went out is itself the forensic signal this exists for. */
void srvrun_qlog_stream_sent(
    const srvrun_cfg*   cfg,
    const srvrun_conn*  c,
    u64                 now_ms,
    u64                 pn,
    const stream_frame* f) {
  char                            rec[192];
  usz                             n;
  wired_qlogevent_stream_frame_in in;
  if (!cfg->qlog_path) {
    return;
  }
  in = (wired_qlogevent_stream_frame_in){
      f->stream_id, f->offset, f->length, f->fin, pn};
  n = wired_qlogevent_stream_frame(
      rec, sizeof rec, now_ms, c->qlog_slot, "stream_frame_sent", &in);
  if (n) {
    wired_qlog_append(cfg->qlog_path, wired_span_of((const u8*)rec, n));
  }
}

srvrun_rxmark srvrun_rx_mark(const wired_srvloop* l) {
  return (srvrun_rxmark){
      l->path[l->rxp].app_rx_seen,
      l->path[l->rxp].app_rx_pn,
      l->hs_rx_seen,
      l->hs_rx_pn,
      l->hs_acked,
      l->rx_admitted[LEVEL_HANDSHAKE],
      l->rx_admitted[LEVEL_ONERTT],
      l->ackst.rx_fresh,
      l->rx_datagram_n,
      l->hs_rx_elicit};
}

/* RFC 9002 6.2.4: 1 if an ack-eliciting Handshake packet was admitted
 * since m -- a client probe; an ACK-only packet is not one. */
int srvrun_rx_hs_eliciting(const srvrun_rxmark* m, const wired_srvloop* l) {
  return l->hs_rx_elicit != m->hs_elicit;
}

/* RFC 9000 10.1 / 12.3: 1 if a Handshake packet was admitted since m (opened
 * and not a duplicate). */
int srvrun_rx_hs_processed(const srvrun_rxmark* m, const wired_srvloop* l) {
  return l->rx_admitted[LEVEL_HANDSHAKE] != m->hs_adm;
}

/* RFC 9000 10.1 / 12.3: 1 if a Handshake or 1-RTT packet was admitted since
 * m -- "received and processed successfully"; a duplicate or an
 * undecryptable packet is not. */
int srvrun_rx_processed(const srvrun_rxmark* m, const wired_srvloop* l) {
  return srvrun_rx_hs_processed(m, l) ||
         l->rx_admitted[LEVEL_ONERTT] != m->app_adm;
}

int srvrun_rx_app_adv(const srvrun_rxmark* m, const wired_srvloop* l) {
  const srvloop_path* p = &l->path[l->rxp];
  return p->app_rx_seen != m->app_seen || p->app_rx_pn != m->app_pn;
}

static int srvrun_rx_hs_adv(const srvrun_rxmark* m, const wired_srvloop* l) {
  return l->hs_rx_seen != m->hs_seen || l->hs_rx_pn != m->hs_pn;
}

static int srvrun_rx_advanced(const srvrun_rxmark* m, const wired_srvloop* l) {
  return srvrun_rx_app_adv(m, l) || srvrun_rx_hs_adv(m, l);
}

/* The PN to log for this step: the 1-RTT space's if it moved, else the
 * Handshake space's. */
static u64 srvrun_rx_pn(const srvrun_rxmark* m, const wired_srvloop* l) {
  return srvrun_rx_app_adv(m, l) ? l->path[l->rxp].app_rx_pn : l->hs_rx_pn;
}

/* Log packet_received once per datagram that advanced a receive PN. */
void srvrun_note_recv(
    const srvrun_step_ctx* ctx,
    const srvrun_rxmark*   m,
    const srvrun_conn*     c,
    usz                    bytes) {
  if (srvrun_rx_advanced(m, &c->l)) {
    srvrun_qlog_recv(ctx->cfg, c, srvrun_rx_pn(m, &c->l), bytes);
  }
}
