#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_ISSUE_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_ISSUE_H

/* Internal to srvrun: routing a datagram's DCID to its slot and issuing
 * this server's own connection IDs (srvrun_claim.c / srvrun_retry.c).
 * Split from srvrun_impl.h, which includes this header after the
 * srvrun_cfg / srvrun_step_ctx types it needs; not for direct inclusion. */

wired_span srvrun_dcid(wired_mspan dg, u8 short_hdr_len);
int        srvrun_find_slot(const srvrun_step_ctx* ctx, wired_span dcid);
int        srvrun_claim_refused(wired_span dcid, int is_initial);
int        srvrun_claim_slot(
    const srvrun_step_ctx* ctx, wired_span dcid, int is_initial);
int srvrun_issue_cid(
    const srvrun_cfg* cfg, const conntable* t, u8* cid, u8 cid_len);
/* 1 when this run embeds its worker index into issued CIDs under the
 * reuseport steering key (srvrun_claim.c). */
int  srvrun_udp_steer_routing(const srvrun_cfg* cfg);
void srvrun_issue_spare_cid(
    const srvrun_cfg* cfg, const conntable* t, srvrun_conn* c);
int srvrun_open_slot(
    const srvrun_step_ctx* ctx, wired_span dcid, int is_initial);

/* The peer retiring our IDs, and announcing new ones (srvrun_own_cid.c). */
void srvrun_path_take_retires(const srvrun_step_ctx* ctx, srvrun_conn* c);
void srvrun_note_cids(srvrun_conn* c);
/* Replace the IDs the client retired, as far as resend entries are free; the
 * rest waits for a later call. */
void srvrun_own_replace_all(const srvrun_step_ctx* ctx, srvrun_conn* c);
/* Give slot's path a fresh server ID as its which-th (0 or 1); pl gets the
 * frame that announces it. 0 when the RNG failed: nothing changed. Else
 * srvrun_own_reindex has to follow with the largest result of the batch. */
int srvrun_own_make(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    int                    slot,
    int                    which,
    wired_obuf*            pl);
void srvrun_own_reindex(const srvrun_step_ctx* ctx, int r);
/* Issue what the paths the client may open lack (srvrun_mp_cid.c). */
void srvrun_mp_issue(const srvrun_step_ctx* ctx, srvrun_conn* c);
/* Tell the client the largest path ID it may use (RFC 10069 4.6). */
void srvrun_mp_send_max(const srvrun_cfg* cfg, srvrun_conn* c);
/* Resend no kept packet whose frames start with the n bytes at p: a newer one
 * takes its place. */
void srvrun_rst_forget(srvrun_conn* c, const u8* p, usz n);

#endif
