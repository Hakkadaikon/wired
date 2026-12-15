#include "app/http3/server/srvrun/srvrun_gen.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/text/utf8.h"

static int srvrun_bcast_ring_conn(
    wired_srvrun_env* env, int cslot, wired_span data);
static void srvrun_wt_close_record_message(
    srvrun_conn* c, int sidx, wired_span message);
static usz srvrun_wt_streams_open(const srvrun_conn* c);

/* All of one connection's session slots, ANDing per-target success -- split
 * out of wired_server_broadcast_datagram_ring so each loop stays at the CCN
 * gate. */
static int srvrun_bcast_ring_conn(
    wired_srvrun_env* env, int cslot, wired_span data) {
  int ok = 1;
  for (int i = 0; i < SRVRUN_MAX_WT_SESSIONS; i++) {
    ok &= srvrun_bcast_ring_sess(env, cslot, i, data);
  }
  return ok;
}

int wired_server_broadcast_datagram_ring(wired_span data) {
  wired_srvrun_env* env = srvrun_caller_env();
  int               ok  = 1;
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    ok &= srvrun_bcast_ring_conn(env, (int)i, data);
  }
  return ok;
}

/* Copy message into c's own wt_close_msg[sidx] scratch, capped at
 * WTCAPSULE_CLOSE_MESSAGE_MAX (wired_wtcapsule_encode_close's own limit,
 * wtcapsule.h) -- a longer message is truncated rather than rejected, same
 * ponytail policy as this file's other fixed-capacity copies (e.g. wt_path).
 * draft-ietf-webtrans-http3-16 SS6 (new MUST): the truncation point is the
 * last whole UTF-8 character boundary at or before the cap
 * (utf8_truncate_len), not a raw byte count -- a byte cut mid
 * multi-byte sequence would hand the peer an invalid UTF-8 message. */
static void srvrun_wt_close_record_message(
    srvrun_conn* c, int sidx, wired_span message) {
  usz n = utf8_truncate_len(message, WTCAPSULE_CLOSE_MESSAGE_MAX);
  bytes_memcpy(c->wt_close_msg[sidx], message.p, n);
  c->wt_close_msg_len[sidx] = n;
}

static int srvrun_wt_drain_session_quic(wired_wt_session* s) {
  srvrun_conn* c    = srvrun_session_conn(s);
  int          sidx = srvrun_wt_session_slot_or_absent(c, s);
  /* draft-ietf-moq-transport-19 3.6: raw QUIC has no WT_DRAIN_SESSION */
  if (sidx < 0 || srvrun_conn_is_raw(c)) {
    return 0;
  }
  c->wt_drain_pending[sidx] = 1;
  return 1;
}

/* QMux has no WT_DRAIN_SESSION: success with the session left open, MoQT
 * GOAWAY being the app's drain signal. */
int wired_server_wt_drain_session(wired_wt_session* s) {
  return qxsrv_wt_owns(s) || srvrun_wt_drain_session_quic(s);
}

/* Client-opened WT stream slots in use on c, 0 for a connection that is
 * down (a freed slot's tables are not cleared). */
static usz srvrun_wt_streams_open(const srvrun_conn* c) {
  return c->up ? srvrun_wt_bidi_slots_in_use(c) + srvrun_wt_uni_slots_in_use(c)
               : 0;
}

int wired_server_wt_occupancy(wired_wt_occupancy* out) {
  wired_srvrun_env* env = srvrun_caller_env();
  out->sessions         = srvrun_wt_active_pool(env, 0);
  out->sessions_cap     = srvrun_pool_cap(env, 0);
  out->peer_streams     = 0;
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    out->peer_streams += srvrun_wt_streams_open(&env->conns[i]);
  }
  out->peer_streams_cap =
      (usz)WIRED_CONNTABLE_CAP *
      (WIRED_SRVLOOP_MAX_WT_STREAMS + WIRED_SRVLOOP_MAX_WT_UNI_STREAMS);
  return 1;
}

static int srvrun_session_is_raw_quic(wired_wt_session* s) {
  srvrun_conn* c = srvrun_session_conn(s);
  return c && srvrun_conn_is_raw(c);
}

/* A moqt-NNqx session over QMux is raw: no WT signal, no capsules. An
 * h3qx WebTransport session is not (qxsrv_wt_raw). */
int wired_server_session_is_raw(wired_wt_session* s) {
  return qxsrv_wt_raw(s) || srvrun_session_is_raw_quic(s);
}

static int srvrun_wt_close_session_quic(
    wired_wt_session* s, u32 app_error_code, wired_span message) {
  srvrun_conn* c    = srvrun_session_conn(s);
  int          sidx = srvrun_wt_session_slot_or_absent(c, s);
  if (sidx < 0) {
    return 0;
  }
  c->wt_close_code[sidx] = app_error_code;
  srvrun_wt_close_record_message(c, sidx, message);
  c->wt_close_pending[sidx] = 1;
  return 1;
}

int wired_server_wt_close_session(
    wired_wt_session* s, u32 app_error_code, wired_span message) {
  return qxsrv_wt_mine(s)
             ? qxsrv_wt_close(s, app_error_code, message)
             : srvrun_wt_close_session_quic(s, app_error_code, message);
}
