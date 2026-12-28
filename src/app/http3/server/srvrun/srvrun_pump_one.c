#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

static int srvrun_pump_one_wt_slice(
    const srvrun_step_ctx* ctx, srvrun_conn* c, srvrun_wtsend* w);
static u32 srvrun_wtsend_ready_key(
    const srvrun_conn* c, const srvrun_wtsend* w);
static int srvrun_wt_same_flow_class(
    const srvrun_wtsend* v, const srvrun_wtsend* w);
static int srvrun_wt_ranks_before(
    const srvrun_wtsend* v, const srvrun_wtsend* w);
static int srvrun_wt_goes_before(
    const srvrun_conn* c, const srvrun_wtsend* v, const srvrun_wtsend* w);
static int srvrun_wt_flow_beaten(
    const srvrun_conn* c, const srvrun_wtsend* w, u64 live);

/* Send one slice from WT send slot w under the same gates -- or, once its
 * own sess has nothing left to give (wired_sendsess_take), a bare FIN if
 * one is pending. */
static int srvrun_pump_one_wt_slice(
    const srvrun_step_ctx* ctx, srvrun_conn* c, srvrun_wtsend* w) {
  wired_sendq_slice sl;
  if (!srvrun_wtsend_gate_ok(c, w)) {
    srvrun_notify_conn_blocked(ctx, c);
    srvrun_notify_stream_blocked(
        ctx, c, w->stream_id, &w->sess, w->stream_credit, &w->sdb);
    return 0;
  }
  if (srvrun_take_slice(c, &w->sess, &sl)) {
    return srvrun_send_taken(
        ctx, c, &w->sess, w->stream_id, &sl, srvrun_wt_slice_fin(w, &sl));
  }
  return srvrun_pump_wt_fin_only(ctx, c, w);
}

/* srvrun_pump_one's cached-total delta wrapper, WT-slot flavor. */
int srvrun_pump_one_wt(
    const srvrun_step_ctx* ctx, srvrun_conn* c, srvrun_wtsend* w) {
  /* Same as srvrun_pump_one: a released slot never sends again -- for a
   * view round its bytes are the app's buffer, free once inflight is 0. */
  if (!w->in_use) {
    return 0;
  }
  usz inf0 = wired_sendsess_inflight_bytes(&w->sess);
  usz con0 = srvrun_sess_consumed(&w->sess);
  int sent = srvrun_pump_one_wt_slice(ctx, c, w);
  usz inf1 = wired_sendsess_inflight_bytes(&w->sess);
  c->pth[c->l.txp].acct_inflight += inf1 - inf0;
  c->acct_consumed += srvrun_sess_consumed(&w->sess) - con0;
  if (sent) {
    w->served = ++c->wtx.slices;
    srvrun_pace_charge(c, inf1 - inf0);
  }
  return sent;
}

/* w's RFC 9218 2.1 urgency: the app's wired_server_wt_stream_priority
 * value, or the default when never set. */
u8 srvrun_wtsend_urgency(const srvrun_wtsend* w) {
  return w->urgency1 ? (u8)(w->urgency1 - 1) : H3_URGENCY_DEFAULT;
}

/* w could send a slice right now. */
int srvrun_wtsend_ready(const srvrun_conn* c, const srvrun_wtsend* w) {
  return w->in_use &&
         (srvrun_wtsend_has_work(w) | srvrun_mps_copy_waits(c, &w->sess)) &&
         srvrun_wtsend_gate_ok(c, w);
}

/* w's class key: (urgency, fine) packed so lexicographic order is plain
 * integer order. */
u32 srvrun_wtsend_key(const srvrun_wtsend* w) {
  return (u32)srvrun_wtsend_urgency(w) << 16 | w->fine;
}

/* w's class key when it could send a slice right now, else the idle
 * sentinel -- a stream blocked by its own flow-control credit must not
 * hold back less urgent ones (RFC 9218 10: unused capacity goes to the
 * next class). */
static u32 srvrun_wtsend_ready_key(
    const srvrun_conn* c, const srvrun_wtsend* w) {
  return srvrun_wtsend_ready(c, w) ? srvrun_wtsend_key(w) : SRVRUN_WT_KEY_IDLE;
}

/* The best class among the slots that can send this pass, the idle
 * sentinel when none can (every in-use slot is then visited, as before
 * classes existed, so the blocked-path signals still fire). One pass over
 * the in-use slots (live, srvrun_wtsend_live), no sort. */
u32 srvrun_wt_pass_key(const srvrun_conn* c, u64 live) {
  u32 m = SRVRUN_WT_KEY_IDLE;
  for (u64 b = live; b; b &= b - 1) {
    u32 k = srvrun_wtsend_ready_key(c, &c->wtsend[bits_ctz64(b)]);
    if (k < m) {
      m = k;
    }
  }
  return m;
}

static int srvrun_resp_has_new(const srvrun_conn* c, const srvrun_resp* r) {
  return (!wired_sendq_all_sent(&r->sess.q) |
          srvrun_mps_copy_waits(c, &r->sess)) &&
         srvrun_mps_here(c, &r->sess);
}

/* r has new bytes to send, and window, credit and log let them go. */
static int srvrun_resp_new_ready(const srvrun_conn* c, const srvrun_resp* r) {
  return srvrun_resp_has_new(c, r) &&
         srvrun_can_send_new(c, &r->sess, r->stream_credit);
}

/* A resend waits for the pacer only with several paths (srvrun_probe_owed). */
static int srvrun_resp_resend_ready(
    const srvrun_conn* c, const srvrun_resp* r) {
  return c->mp.n > 1 && srvrun_has_requeued(&r->sess) &&
         srvrun_pump_gate_ok(c, &r->sess, r->stream_credit);
}

static int srvrun_resp_ready(const srvrun_conn* c, const srvrun_resp* r) {
  return r->in_use &&
         (srvrun_resp_new_ready(c, r) || srvrun_resp_resend_ready(c, r));
}

static int srvrun_any_resp_ready(const srvrun_conn* c) {
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    if (srvrun_resp_ready(c, &c->resp[i])) {
      return 1;
    }
  }
  return 0;
}

int srvrun_stream_ready(const srvrun_conn* c) {
  return srvrun_wt_pass_key(c, srvrun_wtsend_maybe(c)) != SRVRUN_WT_KEY_IDLE ||
         srvrun_any_resp_ready(c);
}

/* Asked as if a probe were queued, which the window does not hold
 * (srvrun_cwnd_has_room). */
int srvrun_stream_waits(srvrun_conn* c) {
  srvloop_path* p       = &c->l.path[c->l.txp];
  u8            probe_n = p->probe_n;
  int           waits;
  p->probe_n = 1;
  waits      = srvrun_stream_ready(c);
  p->probe_n = probe_n;
  return waits;
}

/* v and w share a flow and a class. */
static int srvrun_wt_same_flow_class(
    const srvrun_wtsend* v, const srvrun_wtsend* w) {
  return v->flow == w->flow && srvrun_wtsend_key(v) == srvrun_wtsend_key(w);
}

/* v's (order, tie) is lexicographically below w's. */
static int srvrun_wt_ranks_before(
    const srvrun_wtsend* v, const srvrun_wtsend* w) {
  return v->order < w->order || (v->order == w->order && v->tie < w->tie);
}

/* v, ready, goes before w inside their flow and class. */
static int srvrun_wt_goes_before(
    const srvrun_conn* c, const srvrun_wtsend* v, const srvrun_wtsend* w) {
  return srvrun_wt_same_flow_class(v, w) && srvrun_wt_ranks_before(v, w) &&
         srvrun_wtsend_ready(c, v);
}

/* Some ready slot of w's flow and class ranks before w
 * (draft-ietf-moq-transport-22 7.2 rules 3-4: group order, then fill
 * before subscription, then Subgroup ID). */
static int srvrun_wt_flow_beaten(
    const srvrun_conn* c, const srvrun_wtsend* w, u64 live) {
  for (u64 b = live; b; b &= b - 1) {
    if (srvrun_wt_goes_before(c, &c->wtsend[bits_ctz64(b)], w)) {
      return 1;
    }
  }
  return 0;
}

/* w may send this pass as far as its flow goes: flow 0 (control, request
 * and plain streams) is never ordered against anything. */
int srvrun_wt_flow_ok(const srvrun_conn* c, const srvrun_wtsend* w, u64 live) {
  return !w->flow || !srvrun_wt_flow_beaten(c, w, live);
}
