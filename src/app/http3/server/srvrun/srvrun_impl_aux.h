#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_AUX_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_AUX_H

/* Internal to srvrun: the aux listener (wired_srvrun_opt.aux_port) and its
 * share of the connection slots (srvrun_aux.c), and the datagrams that are
 * not QUIC's. */

#include "app/http3/server/srvrun/srvrun_impl_protos4.h"
#include "transport/io/socket/poll/wait.h"

/* Open opt->aux_port, 0 when aux_conns is out of range or the bind fails;
 * 1 when the batch being served arrived on it; the fds a wait covers
 * ({fd, pref_fd?, aux_fd?}), their count returned. */
int srvrun_aux_listen(srvrun_cfg* cfg, const wired_srvrun_opt* opt);
int srvrun_rx_aux(const srvrun_cfg* cfg);
usz srvrun_listen_fds(const srvrun_cfg* cfg, i64 fds[POLL_WAIT_MAX]);
/* A listener's share of the slots (aux: aux_cap, main: the rest); 1 when
 * the share of the listener ctx's batch arrived on is all live (always 0
 * without an aux listener). */
usz srvrun_pool_cap(const wired_srvrun_env* env, int aux);
int srvrun_pool_full(const srvrun_step_ctx* ctx);
/* Active WT sessions on listener aux's connections (srvrun_wt_slot.c). */
usz srvrun_wt_active_pool(const wired_srvrun_env* env, int aux);

/* c's WT session ended: an aux connection closes with it. */
void srvrun_aux_session_ended(const srvrun_cfg* cfg, srvrun_conn* c);

/* Datagrams that are not QUIC's (srvrun_udp.c): take the hook and the send
 * side into the env at start, and hand dg to the hook; 1 when it went there
 * and QUIC must not see it. */
void srvrun_udp_take(const srvrun_cfg* cfg, const wired_srvrun_opt* opt);
int  srvrun_udp_taken(const srvrun_step_ctx* ctx, wired_mspan dg);

/* srvrun_udp_stage.c: dg waits for more of its kind, until the run ends or
 * srvrun_udpq_flush; 1 when it was taken, 0 when it was sent at once and
 * that failed. */
int srvrun_udpq_put(
    wired_srvrun_env* env, const sockaddr* to, u8 dscp, wired_span dg);
void srvrun_udpq_flush(wired_srvrun_env* env);

/* srvrun_stage.c, for both stages: all leaves as segments of seg octets in
 * one sendmsg, with the socket's own mark (tos < 0) or this TOS octet.
 * Negative when the kernel refused, or is known to: send one by one. */
i64 srvrun_gso_send(
    wired_srvrun_env* e,
    i64               fd,
    const sockaddr*   to,
    wired_span        all,
    u16               seg,
    int               tos);
/* Keeps in gso_off that the error r means "not here at all". */
void srvrun_gso_note(wired_srvrun_env* e, i64 r);

/* srvrun_rxdrop.c: one log line for what the kernel dropped at the main
 * socket since the last one, at most every SRVRUN_RXDROP_MS. */
#define SRVRUN_RXDROP_MS 10000
void srvrun_rxdrop_poll(const srvrun_cfg* cfg, u64 now_ms);

#endif
