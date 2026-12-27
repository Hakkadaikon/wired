#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_bbr_has_bw(const srvrun_pth* p);
static u64 srvrun_est_bpms(const srvrun_conn* c);

static int srvrun_wt_stream_send_quic(
    wired_wt_session* s, u64 stream_id, wired_span payload, int fin) {
  srvrun_conn*   c    = srvrun_session_conn(s);
  int            sidx = srvrun_wt_session_slot_or_absent(c, s);
  srvrun_wtsend* w;
  if (!srvrun_wt_reply_flow_ok(sidx, s, payload.n)) {
    srvrun_wt_notify_data_blocked(c, sidx, s, payload.n);
    return srvrun_wtsend_flow_refuse(c);
  }
  w = srvrun_wtsend_owned(c, sidx, stream_id);
  if (!srvrun_wtsend_accept_round(c, w, payload, fin)) {
    c->stat_wtsend_busy += (u64)srvrun_wtsend_busy_reject(w, payload.n);
    return -1;
  }
  c->stat_wtsend_ok++;
  wired_wt_session_note_data_sent(s, payload.n);
  return 1;
}

int wired_server_wt_stream_send(
    wired_wt_session* s, u64 stream_id, wired_span payload, int fin) {
  return qxsrv_wt_owns(s)
             ? qxsrv_wt_send(s, stream_id, payload, fin)
             : srvrun_wt_stream_send_quic(s, stream_id, payload, fin);
}

/* End w's stream after the bytes already staged. Unsent bytes left: the
 * last of them carries the FIN (srvrun_wt_slice_fin). All sent, ACKed or
 * not: an empty FIN frame follows on the next pump (RFC 9000 19.8). The
 * session is not re-armed for it, so data in flight stays logged and is
 * resent if lost. */
void srvrun_wtsend_request_fin(srvrun_wtsend* w) {
  if (wired_sendq_all_sent(&w->sess.q)) {
    w->fin_only_pending = 1;
  } else {
    w->append_open = 0;
  }
}

/* draft-ietf-webtrans-http3-16 SS6: the peer ended session slot sidx (its
 * WT_CLOSE_SESSION, or its FIN on the CONNECT stream, which equals a close
 * with code 0) -- "the recipient MUST either close or reset the stream in
 * response", so this server closes its own side with a FIN at the
 * stream's current end (wt_connect_sent_len, behind any capsule still in
 * flight).
 * A client that waits for the stream to end (transport.closed) settles on
 * it. A CONNECT stream this server already FINs (its own WT_CLOSE_SESSION
 * round) gets nothing more. With every send slot busy the stream is reset
 * instead (draft-ietf-webtrans-http3-16 6: "close or reset"). */
void srvrun_wt_connect_fin(const srvrun_cfg* cfg, srvrun_conn* c, int sidx) {
  srvrun_wtsend* w = srvrun_wt_connect_sender(c, sidx);
  /* RFC 9000 4.5: the reset carries the stream's real final size and ends
   * its send side, so a late STOP_SENDING draws no Final Size 0 reset */
  if (!w) {
    srvrun_reset_connect_stream_code(cfg, c, sidx, WTERR_SESSION_GONE);
    return;
  }
  if (srvrun_wt_connect_finable(w)) {
    srvrun_wtsend_request_fin(w);
  }
}

static int srvrun_wt_stream_fin_quic(wired_wt_session* s, u64 stream_id) {
  srvrun_conn*   c    = srvrun_session_conn(s);
  int            sidx = srvrun_wt_session_slot_or_absent(c, s);
  srvrun_wtsend* w;
  if (sidx < 0) {
    return -1;
  }
  w = srvrun_wtsend_owned(c, sidx, stream_id);
  if (!srvrun_wtsend_open_slot(w)) {
    return -1;
  }
  srvrun_wtsend_request_fin(w);
  return 1;
}

int wired_server_wt_stream_fin(wired_wt_session* s, u64 stream_id) {
  return qxsrv_wt_owns(s) ? qxsrv_wt_fin(s, stream_id)
                          : srvrun_wt_stream_fin_quic(s, stream_id);
}

/* s's own in-use WT send slot on stream_id, 0 when s resolves to no live
 * connection or s owns no send slot on the id. */
srvrun_wtsend* srvrun_wtsend_of(wired_wt_session* s, u64 stream_id) {
  srvrun_conn* c = srvrun_session_conn(s);
  return c ? srvrun_wtsend_owned(
                 c, srvrun_wt_session_slot_or_absent(c, s), stream_id)
           : 0;
}

static int srvrun_bbr_has_bw(const srvrun_pth* p) {
  return p->cc.algo == CC_ALGO_BBR && p->cc.bbr.btl_bw;
}

/* Delivery rate in B/ms: BBR's btl_bw once sampled, else cwnd / srtt (0
 * before the first RTT sample). */
static u64 srvrun_est_bpms(const srvrun_conn* c) {
  const srvrun_pth* p = &c->pth[srvrun_mp_open_slot(c)];
  if (srvrun_bbr_has_bw(p)) {
    return p->cc.bbr.btl_bw;
  }
  return p->srtt_ms ? p->cc.cwnd / p->srtt_ms : 0;
}

u64 wired_server_wt_est_kbps(wired_wt_session* s) {
  srvrun_conn* c = srvrun_session_conn(s);
  return c ? srvrun_est_bpms(c) * 8 : 0; /* 1 B/ms = 8 kbps */
}

static int srvrun_wt_stream_priority_quic(
    wired_wt_session* s, u64 stream_id, u8 urgency) {
  srvrun_wtsend* w;
  if (urgency > H3_URGENCY_MAX) {
    return -1;
  }
  w = srvrun_wtsend_of(s, stream_id);
  if (!w) {
    return -1;
  }
  w->urgency1 = (u8)(urgency + 1);
  return 1;
}

/* QMux builds frames at call time, so the send order is the caller's call
 * order: priority and schedule are accepted and need no state there. */
int wired_server_wt_stream_priority(
    wired_wt_session* s, u64 stream_id, u8 urgency) {
  return qxsrv_wt_owns(s)
             ? 1
             : srvrun_wt_stream_priority_quic(s, stream_id, urgency);
}

static int srvrun_wt_stream_schedule_quic(
    wired_wt_session* s, u64 stream_id, const wired_wt_sched* k) {
  srvrun_wtsend* w;
  if (srvrun_wt_stream_priority_quic(s, stream_id, k->urgency) < 0) {
    return -1;
  }
  w        = srvrun_wtsend_of(s, stream_id);
  w->fine  = k->fine;
  w->flow  = k->flow;
  w->order = k->order;
  w->tie   = k->tie;
  return 1;
}

int wired_server_wt_stream_schedule(
    wired_wt_session* s, u64 stream_id, const wired_wt_sched* k) {
  return qxsrv_wt_owns(s) ? 1 : srvrun_wt_stream_schedule_quic(s, stream_id, k);
}
