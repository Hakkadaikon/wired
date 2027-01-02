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

/* 1 when the slot's ALPN is http/1.1 and q serves WebSocket or POST. */
int qxsrv_routes_ws(const qxsrv* q, const qxsrv_conn* c);

/* The native ALPN the app is told (draft-ietf-quic-qmux-02 8.1): the TLS
 * one minus "qx", or the one the WebSocket subprotocol picked. */
wired_span qxsrv_native(const qxsrv_conn* c);

/* 1 unless WebSocket or POST is on and qmux_alpns plus " http/1.1" overflows
 * QXSRV_ALPN_LIST. */
int qxsrv_ws_fits(const wired_srvrun_opt* opt);

/* tls.alpns from opt; with WebSocket or POST on, the list plus http/1.1 (also
 * the id for a ClientHello without ALPN, RFC 7301 3.2), the path and the
 * native ALPNs a subprotocol picks from. */
void qxsrv_ws_conf(qxsrv* q, const wired_srvrun_opt* opt);

/* Our QX_TRANSPORT_PARAMETERS for MoQT (draft-ietf-quic-qmux-02 5). */
qxtp qxsrv_moqt_tp(const wired_srvboot_id* id);

/* End the slot's session (qxconn_abort once started), close the fd and
 * wipe the slot back to FREE. */
void qxsrv_drop(qxsrv* q, qxsrv_conn* c);

/* One accept: 0 when none is waiting (qxsrv_accept.c). */
int qxsrv_accept_one(qxsrv* q, u64 now_ms);

/* The PROXY protocol in front of TLS (qxsrv_proxy.c). */

/* opt->qmux_proxy into q; 0 when it is set but not a list of prefixes. */
int qxsrv_proxy_conf(qxsrv* q, const wired_srvrun_opt* opt);

/* 1 when a connection from peer may come in: every one while no proxy is
 * configured, else a listed proxy's only. */
int qxsrv_proxy_admits(const qxsrv* q, const sockaddr* peer);

/* One read of header octets, never one behind the header; the end of the
 * header names c->peer and starts TLS. Returns 1 while more can be read. */
int qxsrv_proxy_read(qxsrv_conn* c);

/* One step of a live slot at now_ms: read, tick, write, close. */
void qxsrv_conn_step(qxsrv* q, qxsrv_conn* c, u64 now_ms);

/* Start QMux on the slot (phase QMUX, a session generation, our
 * QX_TRANSPORT_PARAMETERS first, draft-ietf-quic-qmux-02 4.2). */
void qxsrv_qmux_begin(qxsrv* q, qxsrv_conn* c);

/* qxsrv_qmux_begin with the given transport parameters and event table
 * (the h3qx route differs in both). */
void qxsrv_qmux_launch(
    qxsrv* q, qxsrv_conn* c, const qxtp* tp, const qxconn_ev* ev);

/* 1 when the slot's ALPN is h3qx-02 (HTTP/3 over QMux). */
int qxsrv_routes_h3(const qxsrv_conn* c);

/* Start HTTP/3 over QMux on the slot (qxsrv_h3.c): h3 transport
 * parameters, the h3qx event table, an h3qx pool entry. */
void qxsrv_h3_begin(qxsrv* q, qxsrv_conn* c);

/* Every step of an h3qx slot: the responses qxconn refused before
 * (h3qx_tick); a no-op for other slots. */
void qxsrv_h3_tick(qxsrv_conn* c);

/* wired_server_wt_close_session on an h3qx connection (h3qx_wt_end); 1
 * for one already closing, as qxsrv_close. */
int qxsrv_h3_wt_close(qxsrv_conn* c, u32 code, wired_span reason);

/* The Frames of one received record (or WebSocket message) into qxconn;
 * ctx is the slot. Returns qxconn_on_record's result. */
int qxsrv_on_rec(void* ctx, wired_span frames);

/* Close with transport error err (a ctl op). */
void qxsrv_error(qxsrv_conn* c, u64 err);

/* 12.2: n empty records (or messages) on the small-record monitor; a
 * trip closes with PROTOCOL_VIOLATION. */
void qxsrv_empties(qxsrv_conn* c, u64 n);

/* QMux over WebSocket (qxsrv_ws.c, draft-lcurley-qmux-websocket-01). */

/* ALPN http/1.1: wait for the upgrade request (WSHS_HEAD_TIMEOUT_MS). */
void qxsrv_ws_begin(qxsrv_conn* c);

/* Request head bytes: the 101 and QMux, or an error status and the
 * close. */
void qxsrv_ws_head(qxsrv* q, qxsrv_conn* c, wired_span app);

/* 1 when target's path (its query left out) is path; 0 for path 0. */
int qxsrv_path_is(const char* path, wired_span target);

/* The app's verdict on an Origin (wt_origin_check); 1 with no check. */
int qxsrv_origin_ok(const qxsrv* q, wired_span origin, wired_span host);

/* One HTTP/1.1 POST (qxsrv_post.c). */

/* 1 when q serves POST and the slot's head starts as one. */
int qxsrv_post_is(const qxsrv* q, const qxsrv_conn* c);

/* The head grew; rest is what did not fit into it (body bytes). Once the
 * head is complete: the body phase, or an error status and the close. */
void qxsrv_post_head(qxsrv* q, qxsrv_conn* c, wired_span rest);

/* Body bytes; the last one runs the handler, answers and closes. */
void qxsrv_post_app(qxsrv* q, qxsrv_conn* c, wired_span app);

/* POST after the write: 408 once the body deadline passed. */
void qxsrv_post_reap(qxsrv* q, qxsrv_conn* c);

/* Client frames: messages into qxconn, Pong and Close written back. */
void qxsrv_ws_app(qxsrv_conn* c, wired_span app);

/* Seal an op's QMux records as binary messages, Size dropped. */
void qxsrv_ws_seal(qxsrv_conn* c, const wired_obuf* pt);

/* In the drain step, before close_notify: our Close frame (1001 in
 * shutdown, 1008 after the first-frame timeout or the ping limit, 1002
 * after another error, else 1000) unless one went already. 1 when done or
 * not a WebSocket slot, 0 while the ring has no room (retried until the
 * drain timer ends the slot). */
int qxsrv_ws_bye(const qxsrv* q, qxsrv_conn* c);

/* Write wsconn's due Pong and Close as the ring has room (qxsrv_ws.c). */
void qxsrv_ws_flush(qxsrv_conn* c);

/* 1 once the WebSocket peer's Close arrived. */
int qxsrv_ws_peer(const qxsrv_conn* c);

/* WS_HEAD after the write: 408 once the head deadline passed. */
void qxsrv_ws_reap(qxsrv* q, qxsrv_conn* c);

/* 1 unless the last poll (q->rdy) saw nothing on the fd with revents
 * rev: HUP and ERR count, as the read that follows sees the EOF or
 * error. Without a poll since the last step, every fd is tried. */
static inline int qxsrv_flagged(const qxsrv* q, u16 rev) {
  return !q->rdy || (rev & (POLLIN | POLLHUP | POLLERR));
}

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

/* The plaintext an op may write now so its sealed form (re-framed over
 * WebSocket) fits in free ring bytes. */
usz qxsrv_op_room(const qxsrv_conn* c);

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
