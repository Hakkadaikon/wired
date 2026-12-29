#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_REC_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_REC_H

/* Internal to srvrun: RFC 9002 loss recovery over the sent-packet record
 * (srvrun_recover.c) and the RTT / ACK tick pieces around it. */

#include "app/http3/server/srvrun/srvrun_impl_open.h"
#include "app/http3/server/srvrun/srvrun_impl_protos4.h"
#include "app/http3/server/srvrun/srvrun_impl_tables.h"

/** RFC 9002 6.2.4: ack-eliciting packets one PTO may send (up to two). */
#define SRVRUN_PTO_PROBES 2

u64  srvrun_loss_delay_us(const srvrun_pth* p);
u64  srvrun_peer_max_ack_delay_us(const srvrun_conn* c);
void srvrun_rtt_update(
    srvrun_conn* c, int slot, u64 sample_ms, u64 ack_delay_us);
int  srvrun_pn_acked(const srvloop_path* p, u64 pn);
int  srvrun_cc_recovering(const srvrun_pth* p, u64 sent_ms);
void srvrun_ackstep_note(srvrun_pth* p, u64 sent_ms, u64 bytes);
void srvrun_ackstep_scan(srvrun_conn* c, int slot, u64 now_ms);
void srvrun_ackstep_grow(srvrun_pth* p, u64 now_ms);
void srvrun_rec_on_acks(srvrun_conn* c, int slot, u64 now_ms);
void srvrun_rec_detect(srvrun_conn* c, int slot, u64 now_ms);
usz  srvrun_bytes_in_flight(const srvrun_conn* c, int slot);
usz  srvrun_boot_inflight(const srvrun_conn* c);
int  srvrun_rec_eliciting(const srvrun_conn* c, int slot);
int  srvrun_slices_on(const srvrun_conn* c, int slot);
int  srvrun_loss_timer_due(const srvrun_conn* c, int slot, u64 now_ms);
void srvrun_loss_timer_slot(const srvrun_step_ctx* ctx, int slot);
void srvrun_ack_tick_slot(const srvrun_step_ctx* ctx, int slot);
/* When a timer of c, or of one of its paths, is due, monotonic ms; 0 = not
 * armed. */
u64 srvrun_loss_at_ms(const srvrun_conn* c, int slot);
u64 srvrun_boot_pto_at_ms(const srvrun_conn* c);
u64 srvrun_ack_at_ms(const srvrun_conn* c, int slot);
/* 1 when some send slot of c passes every gate but the pacer's. */
int srvrun_stream_ready(const srvrun_conn* c);
/* The same but for the congestion window's gate, too. */
int srvrun_stream_waits(srvrun_conn* c);
/* When the path's PTO is due if srvrun_pto_armed, which it does not check. */
u64 srvrun_pto_at_ms(const srvrun_conn* c, int slot);
/* Advance p's token bucket to now_us. */
void srvrun_pace_refill_at(srvrun_pth* p, u64 now_us);
/* The us at which p's bucket, refilled at the pacing rate, holds need
 * bytes: the first step of its clock with that many. Callers guarantee
 * srtt_ms != 0. */
u64 srvrun_pace_tokens_at_us(const srvrun_pth* p, u64 need);
/* When the path's pacer lets the next STREAM packet go / its bucket holds a
 * DATAGRAM packet with len payload bytes, monotonic us; 0 = the path is not
 * paced, or cwnd holds the DATAGRAM. */
u64  srvrun_pace_stream_at_us(const srvrun_conn* c, int slot);
u64  srvrun_pace_dg_at_us(const srvrun_conn* c, int slot, usz len);
void srvrun_pace_charge_dg(srvrun_conn* c, usz bytes);
void srvrun_loss_pass(
    const srvrun_cfg* cfg,
    srvrun_conn*      c,
    int               slot,
    u64               now_ms,
    u64               largest_before);

/* RFC 9002 6.2 for the boot flight's Initial and Handshake spaces
 * (srvrun_boot.c, srvrun_resend.c, srvrun_boot_pto.c). */
int srvrun_boot_ini_done(const srvrun_conn* c);
usz srvrun_boot_resend_hs(const srvrun_cfg* cfg, srvrun_conn* c, usz max);
usz srvrun_boot_send_hs_upto(
    const srvrun_cfg* cfg, srvrun_conn* c, int confirmed, usz max);
int srvrun_boot_hs_armed(const srvrun_conn* c);
int srvrun_boot_mark(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int sp, int sent);
int  srvrun_resend_ini(const srvrun_step_ctx* ctx, srvrun_conn* c);
int  srvrun_boot_hs_probe(const srvrun_step_ctx* ctx, srvrun_conn* c);
void srvrun_boot_on_client_initial(
    const srvrun_step_ctx* ctx, srvrun_conn* c, wired_mspan dg);

/* RFC 9002 6.2.4: the unacknowledged confirmation as c's PTO probe; 0 when
 * there is none to send. */
int srvrun_reconfirm_probe(const srvrun_step_ctx* ctx, srvrun_conn* c);
/* The latest packet carrying HANDSHAKE_DONE left the sent-packet record
 * without an ACK: declared lost (RFC 9002 6.1), or never recorded because
 * the record was full. Or its path is skipped (srvrun_pth.skipped). */
int srvrun_reconfirm_lost(const srvrun_conn* c);
/* RFC 9000 13.3: a lost confirmation is resent without waiting for a
 * Handshake probe. A client that takes the first 1-RTT ACK as confirmation
 * (RFC 9001 4.1.2) has dropped its Handshake keys, sends no such probe, and
 * waits in silence for the SETTINGS in the same packet. */
void srvrun_reconfirm_slot(const srvrun_step_ctx* ctx, int slot);
/* Paths (srvrun_impl_mp.h). */
void srvrun_pth_init(
    const srvrun_cfg* cfg, srvrun_pth* p, const sockaddr* peer, i64 fd);
/* The stream bytes per packet of path h (srvrun_mps), and the smallest of all
 * open paths (srvrun_mp_skip.c). */
usz  srvrun_path_mps(const srvrun_pth* h);
usz  srvrun_mp_chunk(const srvrun_conn* c);
int  srvrun_mp_open_slot(const srvrun_conn* c);
void srvrun_mp_tx_default(srvrun_conn* c, int in_step);
void srvrun_mp_acct_split(srvrun_conn* c);
/* The largest PTO, without backoff, of the validating and open paths. */
u64 srvrun_mp_max_pto_ms(const srvrun_conn* c);

/* The best open path other than slot: one that answers, else the one with the
 * fewest PTOs, the lowest at a tie; -1 if there is none (srvrun_mp_skip.c). */
int srvrun_mp_other_open(const srvrun_conn* c, int slot);
/* The PTO of path slot fired: skip the path if it was the second in a row. */
void srvrun_mp_note_pto(srvrun_conn* c, int slot, u64 now_ms);
/* A packet sent on slot was acknowledged: the path answers. */
void srvrun_mp_note_ack(srvrun_conn* c, int slot);
/* Queue what is in flight on the skipped paths for a resend on the current
 * one. What a full requeue leaves behind follows in a later pass. */
void srvrun_mp_requeue_skipped(srvrun_conn* c);

/* Take s's slices off path slot, for another path to send (srvrun_mp_away.c).
 */
void srvrun_mp_away(srvrun_conn* c, int slot, wired_sendsess* s);
/* What the step's ACKs of path slot say about the slices that left it: when the
 * rest is lost, it is added to span. Returns how many were. */
usz srvrun_mp_away_reap(srvrun_conn* c, int slot, srvrun_loss_span* span);
/* Add the lost slice l of path p to s. */
void srvrun_loss_span_add(
    const srvrun_pth*                p,
    srvrun_loss_span*                s,
    const wired_sendsess_lost_slice* l);

#endif
