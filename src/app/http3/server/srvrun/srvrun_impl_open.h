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
u64 srvrun_path_abandon_ms(const srvrun_conn* c);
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
/* The client's address on the send path is validated. */
void srvrun_mp_validated(srvrun_conn* c);

/** RFC 10069 4.2.1: PATH_RESOURCE_LIMIT_REACHED. */
#define SRVRUN_MP_RESOURCES 0x3e75
/** RFC 10069 4.2.1: PATH_UNSTABLE_OR_POOR. */
#define SRVRUN_MP_POOR 0x3e76
/** RFC 10069 4.2.1: NO_CID_AVAILABLE_FOR_PATH. */
#define SRVRUN_MP_NO_CID 0x3e77
/* Give up the path of slot, with another one open, and tell the client why.
 * The best open path is the send path afterwards (srvrun_mp_abandon.c). */
void srvrun_mp_abandon(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err);
/* Give up the path of slot, which does not work; 0 if no other one is open. */
int srvrun_mp_poor(const srvrun_cfg* cfg, srvrun_conn* c, int slot);
/* Give up the send path if its validation came to nothing. */
void srvrun_mp_check_validation(const srvrun_cfg* cfg, srvrun_conn* c);
/* What was kept for a resend on slot is due now, with its full number of
 * tries: the silence was the path's. */
void srvrun_mp_rst_move(srvrun_conn* c, int slot, u64 now_ms);

#endif
