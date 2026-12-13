#ifndef APP_HTTP3_SERVER_QXSRV_QXSRV_IMPL_H
#define APP_HTTP3_SERVER_QXSRV_QXSRV_IMPL_H

/* Internal to qxsrv. Two-way dependency with srvrun: qxsrv reads
 * srvrun_cfg (srvrun-internal), and srvrun holds the running side in
 * env->qx. */

#include "app/http3/server/qxsrv/qxsrv.h"
#include "common/arch/sysops.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "common/diag/error/error.h"
#include "transport/io/socket/poll/wait.h"
#include "transport/io/socket/tcp/tcpc.h"
#include "transport/io/socket/tcp/tcpl.h"

/* The events a slot gets unless qxsrv_set_conn_ev installs others: the
 * session bridge to the srvrun callbacks (qxsrv_bridge.c). */
extern const qxconn_ev qxsrv_bridge_ev;

/* 1 for a moqt-NNqx id, with native set to it minus "qx"
 * (draft-ietf-quic-qmux-02 8.1); 0 otherwise (native empty). */
int qxsrv_alpn_native(wired_span alpn, wired_span* native);

/* 1 when every space-separated id of list (0 = none) is moqt-NNqx. */
int qxsrv_alpns_ok(const char* list);

/* 1 when the slot's negotiated ALPN is served over QMux. */
int qxsrv_routes_qmux(const qxsrv_conn* c);

/* Our QX_TRANSPORT_PARAMETERS for MoQT (draft-ietf-quic-qmux-02 5). */
qxtp qxsrv_moqt_tp(const wired_srvboot_id* id);

/* End the slot's session (qxconn_abort once started), close the fd and
 * wipe the slot back to FREE. */
void qxsrv_drop(qxsrv* q, qxsrv_conn* c);

/* One step of a live slot at now_ms: read, tick, write, close. */
void qxsrv_conn_step(qxsrv* q, qxsrv_conn* c, u64 now_ms);

/* Unsent ring bytes. */
static inline usz qxsrv_tx_queued(const qxsrv_conn* c) {
  return (usz)(c->tx_total - c->tx_sent);
}

/* The ring's free tail (compacted first); add what is written to
 * tx_total. */
wired_obuf qxsrv_tx_room(qxsrv_conn* c);

/* A control op: the slot's ctl buffer cut to what the ring can take, its
 * sealed size reserved until qxsrv_ctl_end seals it into the ring. */
wired_obuf qxsrv_ctl(qxsrv_conn* c);
void       qxsrv_ctl_end(qxsrv_conn* c, const wired_obuf* o);

/* A send or close op: the shared plaintext staging buffer from its cursor
 * on, cut and reserved the same way. */
wired_obuf qxsrv_pt(qxsrv_conn* c);
void       qxsrv_pt_end(qxsrv_conn* c, const wired_obuf* o);

/* Seal QMux bytes into TLS records in the ring; a failure marks the slot
 * gone. */
void qxsrv_seal(qxsrv_conn* c, const wired_obuf* pt);

/* Free ring bytes beside those open ops reserved. */
usz qxsrv_tx_free(const qxsrv_conn* c);

/* One socket write of the ring (the rest waits for POLLOUT). */
void qxsrv_flush(qxsrv_conn* c);

/* The plaintext an op may write so its sealed form fits in free ring
 * bytes. */
usz qxsrv_fit(usz free);

/* Before the write: a QMux close starts the drain (qxsrv_close.c). */
void qxsrv_settle(qxsrv* q, qxsrv_conn* c);

/* After the write: SHUT_WR, the drain end and closing gone slots. */
void qxsrv_reap(qxsrv* q, qxsrv_conn* c);

/* 1 while v has unmoved bytes or its last byte is still in the ring. */
int qxsrv_view_live(const qxsrv_conn* c, const qxsrv_view* v);

/* A free view slot, or QXCONN_MAX_STREAMS. */
usz qxsrv_view_free(const qxsrv_conn* c);

/* Write d (and FIN) on sid now, all or nothing; a refusal for credit may
 * still write DATA_BLOCKED. */
int qxsrv_copy(qxsrv_conn* c, u64 sid, wired_span d, int fin);

/* Hold d as a view on sid (a free slot and a writable stream needed). */
int qxsrv_hold(qxsrv_conn* c, u64 sid, wired_span d, int fin);

/* Move held views into the ring as credit and room allow
 * (qxsrv_send.c). */
void qxsrv_views(qxsrv_conn* c);

#endif
