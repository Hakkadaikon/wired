#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_DGSEND_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_DGSEND_H

/* Session-addressed DATAGRAM ring: send side (srvrun_dgring_send.c). */
#include "app/http3/server/srvrun/srvrun_impl_protos2.h"

int srvrun_dg_cwnd_blocked(const srvrun_conn* c, int slot, usz len);
int srvrun_dg_refill_held(srvrun_conn* c, usz len, u64 now_ms);
/* RFC 9221 5.1: send the most urgent queued ring entry whose connection's
 * window and pacer allow it at now_ms; 0 when none can be sent. */
int srvrun_dgring_send_best(
    const srvrun_cfg* cfg, srvrun_state* st, u64 now_ms);
/* Ring entry i (0 = the head); remove frees it, older entries shift up. */
srvrun_dgring_entry* srvrun_dgring_at(wired_srvrun_env* env, usz i);
void                 srvrun_dgring_remove(wired_srvrun_env* env, usz i);
/* When the pacer lets entry i go (srvrun_pace_dg_at_ms); 0 = no timer. */
u64 srvrun_dgring_at_ms(wired_srvrun_env* env, const srvrun_state* st, usz i);
/* Full ring: drop the oldest entry of a connection holding more entries
 * than slot (srvrun_dgring_evict.c); 0 when none. */
int  srvrun_dgring_evict(wired_srvrun_env* env, int slot);
void srvrun_dgring_drain(const srvrun_cfg* cfg, srvrun_state* st, u64 now_ms);
/* A slice has gone or no stream waits any more: DATAGRAMs need not wait. */
void srvrun_stream_served(srvrun_conn* c);
/* How long streams of c may keep a DATAGRAM waiting. */
u64 srvrun_dgring_wait_ms(const srvrun_conn* c);
/* 1 when connection slot's oldest ring entry has waited past its bound
 * behind that connection's streams (stamps first-seen times on the way) and
 * no stream is late itself: then a slice goes first. */
int srvrun_dgring_overdue(const srvrun_step_ctx* ctx, int slot);
/* 1 when connection slot's window or pacer holds a ring entry back: its
 * oldest one, which is enough, since any it lets go leaves in this step. */
int srvrun_dgring_holds(const srvrun_step_ctx* ctx, int slot);

#endif
