#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_PART3B_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_PART3B_H

/* Second half of srvrun_impl_protos3.h (split for the Halstead file cap). */

#include "app/http3/server/srvrun/srvrun_impl_protos3.h"

void srvrun_noprog_note(srvrun_conn* c, const srvrun_rxmark* m);
int  srvrun_close_on_load(const srvrun_cfg* cfg, srvrun_conn* c);

int srvrun_send_stream_slice(
    const srvrun_step_ctx*   ctx,
    srvrun_conn*             c,
    wired_sendsess*          sess,
    u64                      stream_id,
    const wired_sendq_slice* sl,
    u8                       fin);
int srvrun_send_taken(
    const srvrun_step_ctx*   ctx,
    srvrun_conn*             c,
    wired_sendsess*          sess,
    u64                      stream_id,
    const wired_sendq_slice* sl,
    u8                       fin);
int srvrun_send_slice(
    const srvrun_step_ctx*   ctx,
    srvrun_conn*             c,
    srvrun_resp*             r,
    const wired_sendq_slice* sl);
usz  srvrun_wtsend_inflight_bytes(const srvrun_conn* c);
usz  srvrun_inflight_bytes_all(const srvrun_conn* c);
int  srvrun_sess_log_room(const wired_sendsess* sess);
usz  srvrun_conn_consumed_bytes(const srvrun_conn* c);
usz  srvrun_sess_consumed(const wired_sendsess* sess);
usz  srvrun_wtsend_own_bytes(const srvrun_wtsend* w);
void srvrun_acct_resync(srvrun_conn* c);
int  srvrun_conn_credit_has_room(const srvrun_conn* c);
void srvrun_note_stream_wait(const srvrun_step_ctx* ctx, srvrun_conn* c);
void srvrun_note_app_limited(const srvrun_step_ctx* ctx, int slot);
int  srvrun_sess_flow_room(
    const srvrun_conn* c, const wired_sendsess* sess, u64 credit);
int srvrun_cwnd_has_room(const srvrun_conn* c);
int srvrun_can_send_new(
    const srvrun_conn* c, const wired_sendsess* sess, u64 credit);
void           srvrun_apply_conn_credit_update(srvrun_conn* c);
int            srvrun_wtsend_matches(const srvrun_wtsend* w, u64 stream_id);
srvrun_wtsend* srvrun_wtsend_find(srvrun_conn* c, u64 stream_id);
void           srvrun_apply_one_stream_credit_update(srvrun_conn* c, usz i);
void           srvrun_apply_stream_credit_update(srvrun_conn* c);
int            srvrun_has_requeued(const wired_sendsess* sess);
void srvrun_notify_conn_blocked(const srvrun_step_ctx* ctx, srvrun_conn* c);
void srvrun_notify_stream_blocked(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    u64                    stream_id,
    const wired_sendsess*  sess,
    u64                    credit,
    srvrun_blocked_mark*   m);
int srvrun_stream_credit_blocked(
    const srvrun_conn* c, const wired_sendsess* sess, u64 credit);
void srvrun_notify_uni_blocked(const srvrun_cfg* cfg, srvrun_conn* c);
int  srvrun_pump_gate_ok(
    const srvrun_conn* c, const wired_sendsess* sess, u64 credit);
int srvrun_pump_one(const srvrun_step_ctx* ctx, srvrun_conn* c, srvrun_resp* r);
u8  srvrun_wt_slice_fin(const srvrun_wtsend* w, const wired_sendq_slice* sl);
int srvrun_pump_wt_fin_only(
    const srvrun_step_ctx* ctx, srvrun_conn* c, srvrun_wtsend* w);
int srvrun_wtsend_gate_ok(const srvrun_conn* c, const srvrun_wtsend* w);
int srvrun_pump_one_wt(
    const srvrun_step_ctx* ctx, srvrun_conn* c, srvrun_wtsend* w);
u8  srvrun_wtsend_urgency(const srvrun_wtsend* w);
u32 srvrun_wtsend_key(const srvrun_wtsend* w);
int srvrun_wtsend_ready(const srvrun_conn* c, const srvrun_wtsend* w);
u32 srvrun_wt_pass_key(const srvrun_conn* c, u64 live);
u64 srvrun_wtsend_live_scan(const srvrun_conn* c);
u64 srvrun_wtsend_live(srvrun_conn* c);

/* The WT send slots not known free (srvrun_conn.wtx.send_free), one bit
 * per slot: every in-use slot is among them, so a walk of these that still
 * checks in_use sees what a walk of all SRVRUN_WT_SEND_SLOTS would. */
static inline u64 srvrun_wtsend_maybe(const srvrun_conn* c) {
  return (~(u64)0 >> (64 - SRVRUN_WT_SEND_SLOTS)) & ~c->wtx.send_free;
}

/* w has something to put on the wire: a retransmit, unsent bytes, or a
 * pending bare FIN. In line: the pump asks this of every in-use slot on
 * every round. */
static inline int srvrun_wtsend_has_work(const srvrun_wtsend* w) {
  return (w->sess.requeue_n | w->sess.lost_n) != 0 ||
         w->sess.q.cur < w->sess.q.len || w->fin_only_pending;
}

u64  srvrun_wt_fair_mask(srvrun_conn* c, u64 mask);
int  srvrun_wt_open_share_ok(const srvrun_conn* c, int sidx);
int  srvrun_wt_flow_ok(const srvrun_conn* c, const srvrun_wtsend* w, u64 live);
int  srvrun_pump_wt_class(const srvrun_step_ctx* ctx, srvrun_conn* c, u64 mask);
int  srvrun_pump_wt_share(const srvrun_step_ctx* ctx, srvrun_conn* c, u64 live);
int  srvrun_any_resp_in_use(const srvrun_conn* c);
void srvrun_prio_refresh(srvrun_conn* c);
/* RFC 9218 10: one pass over resp[] in prio_order; 1 if any slot sent. */
int  srvrun_pump_resp_round(const srvrun_step_ctx* ctx, srvrun_conn* c);
int  srvrun_pump_round(const srvrun_step_ctx* ctx, srvrun_conn* c);
int  srvrun_any_resp_requeued(const srvrun_conn* c);
int  srvrun_any_wtsend_requeued(const srvrun_conn* c);
int  srvrun_pump_round_gated(const srvrun_step_ctx* ctx, srvrun_conn* c);
int  srvrun_pmtu_probe_outstanding(const srvrun_pth* p);
usz  srvrun_pmtu_probe_len(usz size, usz dcid_len);
void srvrun_pmtu_probe_clear(srvrun_pth* p);
void srvrun_pmtu_rechunk(srvrun_conn* c, int slot);
void srvrun_pmtu_note_ack(srvrun_pth* p, usz bytes, u64 hits, u64 hi);
int  srvrun_pmtu_big_lost(
    const srvrun_pth* p, const wired_sendsess_lost_slice* l);
void srvrun_pmtu_feed_losses(srvrun_conn* c, int slot, usz big);
int  srvrun_pump_opportunity(const srvrun_step_ctx* ctx, srvrun_conn* c);
void srvrun_pump_sess(const srvrun_step_ctx* ctx, int slot);
void srvrun_qlog_lost(
    const srvrun_cfg*                cfg,
    const srvrun_conn*               c,
    u64                              now_ms,
    u64                              stream_id,
    const wired_sendsess_lost_slice* lost,
    usz                              n);
void srvrun_rtt_note(srvrun_conn* c, u64 sample_ms);
void srvrun_seed_boot_rtt(srvrun_conn* c, int was_booting, u64 now_ms);

#endif
