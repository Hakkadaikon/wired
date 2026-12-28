#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_OPEN_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_OPEN_H

/* Internal to srvrun: opening and giving up a path (RFC 10069 3.1, 3.4), and
 * what that takes of RFC 9000's path validation. */

#include "app/http3/server/srvrun/srvrun_impl_protos4.h"

/* srvrun_path_send for the pln payload bytes at pl, which has room for
 * MIN_INITIAL_DATAGRAM. */
int srvrun_path_send_pl(
    const srvrun_cfg*    cfg,
    srvrun_conn*         c,
    const pathsel_key*   k,
    const peercid_entry* e,
    u8*                  pl,
    usz                  pln);
/* What still fits a datagram to k after pln payload bytes, with a connection
 * ID of cid_len bytes. */
usz srvrun_path_room(srvrun_conn* c, const pathsel_key* k, u8 cid_len, usz pln);
usz srvrun_path_challenge_take(srvrun_conn* c);
/* RFC 9000 8.2.4: how long an unanswered PATH_CHALLENGE on the send path is
 * waited for. */
u64 srvrun_path_abandon_ms(const srvrun_conn* c);
/* The peer IDs of the send path no tracked address uses are to be retired. */
void srvrun_path_sweep(const srvrun_cfg* cfg, srvrun_conn* c);

/* RFC 10069 3.1: the path the step's datagram of dgn bytes arrived on is the
 * send path from now on, opened if it is new. 0 if it is not in use
 * (srvrun_mp_open.c). */
int srvrun_mp_on_packet(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    usz                    dgn,
    const srvrun_rxmark*   mark);
/* 1 while nothing but path validation and CONNECTION_CLOSE may leave on the
 * send path: the client abandoned the only open path, or it stopped working,
 * and the next one is not validated yet (srvrun_mp_abandon.c). */
int srvrun_mp_held(const srvrun_conn* c);
/* The client's address on the send path is validated. */
void srvrun_mp_validated(srvrun_conn* c);

/** RFC 10069 4.2.1: PATH_RESOURCE_LIMIT_REACHED. */
#define SRVRUN_MP_RESOURCES 0x3e75
/** RFC 10069 4.2.1: PATH_UNSTABLE_OR_POOR. */
#define SRVRUN_MP_POOR 0x3e76
/* Give up the path of slot, with another one open, and tell the client why.
 * The best open path is the send path afterwards (srvrun_mp_abandon.c). */
void srvrun_mp_abandon(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err);
/* Give up the path of slot, which does not work; 0 if no other one is open. */
int srvrun_mp_poor(const srvrun_cfg* cfg, srvrun_conn* c, int slot);
/* Give up the path of slot, whose probes are used up, and with the only one the
 * connection (RFC 10069 3.4). 0 without the extension. */
int srvrun_mp_spent(const srvrun_cfg* cfg, srvrun_conn* c, int slot);
/* 1 if slot is silent for too long, with another path to use instead. */
int srvrun_mp_silent(const srvrun_conn* c, int slot);
/* srvrun_mp_other_open for the paths in state st (srvrun_mp_skip.c). */
int srvrun_mp_other(const srvrun_conn* c, int slot, u8 st);
/* Answer the PATH_ABANDON frames of the step. */
void srvrun_mp_take_abandons(const srvrun_cfg* cfg, srvrun_conn* c);
/* Give up the send path if its validation came to nothing. */
void srvrun_mp_check_validation(const srvrun_cfg* cfg, srvrun_conn* c);
/* What was kept for a resend on slot is due now, with its full number of
 * tries: the silence was the path's. */
void srvrun_mp_rst_move(srvrun_conn* c, int slot, u64 now_ms);
/* f(c, slot, s) for every send session s in use (srvrun_mp_skip.c). */
void srvrun_mp_each_sess(
    srvrun_conn* c, int slot, void (*f)(srvrun_conn*, int, wired_sendsess*));

/* The path for the next stream data or DATAGRAM among those not in the bit set
 * tried, by wired_srvrun_opt.path_policy; -1 when none is left
 * (srvrun_mp_pick.c). */
int srvrun_mp_pick(const srvrun_conn* c, u32 tried);
/* Slot i may carry data as well as slot open. */
int srvrun_mp_fits(const srvrun_conn* c, int i, int open);
/* srvrun_mp_sched.c: the lower, the better is slot for the next packet. */
u64 srvrun_mps_cost(const srvrun_conn* c, int slot);
/* slot is the best path with room, but one of the full ones gets the data there
 * sooner. */
int srvrun_mps_waits(const srvrun_conn* c, int slot, u32 full);
/* A slice of s in flight on another path, to send here as well. */
int srvrun_mps_copy(
    const srvrun_conn* c, wired_sendsess* s, wired_sendq_slice* out);
int srvrun_mps_copy_waits(const srvrun_conn* c, const wired_sendsess* s);
/* s may send on the send path. */
int srvrun_mps_here(const srvrun_conn* c, const wired_sendsess* s);
/* srvloop_ackst.ack_own */
u8 srvrun_mps_own_acks(const srvrun_conn* c);
/* The first of them; without a path table the send path. */
int srvrun_mp_data_slot(const srvrun_conn* c);
/* A send pass over the paths, the best first. */
void srvrun_mp_pump(const srvrun_step_ctx* ctx, srvrun_conn* c);
/* The path a DATAGRAM of len payload bytes may leave on now; -1 if window or
 * pacer hold it on all (srvrun_dg_refill_held). */
int srvrun_mp_dg_slot(srvrun_conn* c, usz len, u64 now_ms);
/* When the first of the pacers lets it go; 0 = no timer. */
u64 srvrun_mp_dg_at_ms(const srvrun_conn* c, usz len);
/* srvrun_stream_ready for slot; 0 if the policy sends no data there. */
int srvrun_mp_stream_ready(srvrun_conn* c, int slot);

/* Free the slots of abandoned paths whose time is over, and give free ones the
 * next path IDs (srvrun_mp_free.c). */
void srvrun_mp_tick(const srvrun_step_ctx* ctx, srvrun_conn* c);
/* 1 if a path that is not in use needs the poll tick. */
int srvrun_mp_waiting(const srvrun_conn* c);
/* 1 if a live connection issued dcid for a path that is gone, whose reset
 * tokens the client may still hold (RFC 10069 3.4.2). */
int srvrun_mp_dead_hit(const srvrun_step_ctx* ctx, wired_span dcid);

#endif
