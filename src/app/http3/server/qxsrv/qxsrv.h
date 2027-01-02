#ifndef APP_HTTP3_SERVER_QXSRV_QXSRV_H
#define APP_HTTP3_SERVER_QXSRV_QXSRV_H

/* The TCP side of a srvrun run (draft-ietf-quic-qmux-02): one process-wide
 * listener beside the UDP sockets, its connection slots, the pending bound
 * and the per-slot timers. srvrun polls its fds in the same wait and calls
 * qxsrv_step every step. */

#include "app/http1/h1/h1post.h"
#include "app/http1/ws/wsconn.h"
#include "app/http1/ws/wshs.h"
#include "app/http3/server/srvrun/srvrun_impl_cfg.h"
#include "app/http3/server/srvrun/srvrun_impl_srvrun.h"
#include "app/webtransport/session/session/session.h"
#include "common/bytes/iptext/ipnet.h"
#include "tls/handshake/roles/tcpserver/tlss.h"
#include "transport/qmux/conn/qxconn.h"
#include "transport/qmux/rec/qxrec.h"

/* Connection slots: one per moqt_chat peer, well above its room sizes. */
#define QXSRV_MAX_CONNS 64
/* Default bound on connections still in their handshake (opt 0). */
#define QXSRV_PENDING_DEFAULT 32
/* TLS handshake deadline after accept (opt 0). */
#define QXSRV_HS_TIMEOUT_MS 10000
/* Deadline for the peer's first QX_TRANSPORT_PARAMETERS (opt 0). */
#define QXSRV_TP_TIMEOUT_MS 10000
/* Shutdown drain wait before the hard close. */
#define QXSRV_DRAIN_MS 3000

/* The largest payload copied at call time, srvrun's contract
 * (wired_server_wt_open_uni): a larger one is held as a view until it has
 * been written out. Not SRVRUN_WTSEND_BUF itself: TCP has its own window, so
 * raising that one gains nothing here. */
#define QXSRV_OP_MAX 131072
/* One shared plaintext staging buffer per process (ops are serialized):
 * QXSRV_OP_MAX is 9 records of 2 B Size + at most 22 B STREAM header,
 * plus headroom. */
#define QXSRV_PT_BUF (QXSRV_OP_MAX + 1024)
/* Bytes one TLS record adds: 5 B header, 1 B inner type, 16 B tag. */
#define QXSRV_TLS_OVH 22
/* The per-slot ciphertext ring: a copied op is at most 9 TLS records of
 * QXSRV_TLS_OVH more; twice that lets a second op land while the kernel
 * drains, and a refused copied op always fits once the ring drains. */
#define QXSRV_TX_BUF (2 * (QXSRV_OP_MAX + 9 * QXSRV_TLS_OVH) + 2048)
/* Decrypted application data of one TLS record. */
#define QXSRV_RX_BUF TLSS_RX_CAP
/* Ring offsets where a written record ends (the write-side idle restart,
 * draft-ietf-quic-qmux-02 7.1); when full the newest replaces the oldest. */
#define QXSRV_REC_ENDS 64
/* Per-slot control output of one qxconn call: the credit flush
 * (QXCONN_FC_ROOM) plus a CONNECTION_CLOSE and a QX_PING answer. */
#define QXSRV_CTL_BUF (QXCONN_FC_ROOM + 2 * (QXCONN_CTRL_MAX + 8))
/* Ring room needed before a TLS record is read: the control records one
 * record of input can cause (credit for up to 100 streams crossing their
 * thresholds, a close, a ping answer, a KeyUpdate answer). Less room stops
 * reading, so a peer that does not read cannot make the slot buffer. */
#define QXSRV_RX_RESV 8192

typedef enum {
  QXSRV_FREE = 0,
  QXSRV_PROXY, /* the PROXY protocol header (qxsrv_proxy.c) */
  QXSRV_TLS,
  QXSRV_QMUX,
  QXSRV_WS_HEAD,
  QXSRV_POST, /* a POST's body (qxsrv_post.c) */
  QXSRV_DRAIN
} qxsrv_phase;

/** A payload above QXSRV_OP_MAX (the caller's), or one above the
 * stream's credit (copied into the slot's stage), held until written:
 * live while off < len or its last byte (end) is still in the ring.
 * views: ptr=caller|own */
typedef struct {
  const u8* ptr;
  usz       len;
  usz       off; /**< bytes moved into the ring */
  u64       sid;
  u64       end; /**< ring position after the last byte, once off == len */
  int       fin;
} qxsrv_view;

/** One accepted TCP connection.
 * views: ws_alpn=caller, ws_target=slot */
typedef struct qxsrv_conn {
  i64         fd;
  qxsrv_phase phase;
  /** The client, as accept(2) named it, or as the proxy's header did. */
  sockaddr peer;
  u64      accepted_ms;
  /** PROXY, TLS and DRAIN: the slot is closed once the clock reaches it; QMUX:
   * the next qxconn timer (a wakeup only). */
  u64 deadline_ms;
  /** 1 while counted in qxsrv.pending (until the peer's transport
   * parameters are processed). */
  int pending;
  u64 now_ms;   /**< the current step's clock */
  int gone;     /**< EOF, reset or a failed write: close at once */
  int notified; /**< our close_notify is in the ring */
  int shut;     /**< SHUT_WR sent */
  /** An HTTP refusal: the TCP close follows SHUT_WR (RFC 9112 9.6). */
  int hangup;
  /** Ring: the unsent bytes start at tx_off; tx_total bytes were appended
   * and tx_sent accepted by the socket since accept. */
  usz tx_off;
  u64 tx_total;
  u64 tx_sent;
  /** Ring bytes promised to a control op still open. */
  usz        tx_resv;
  u64        rec_end[QXSRV_REC_ENDS];
  usz        rec_head;
  usz        rec_n;
  qxsrv_view views[QXCONN_MAX_STREAMS];
  /** Staging for one copied payload above its stream's credit, drained
   * as a view: a peer whose stream window is under QXSRV_OP_MAX never
   * raises it for data it never got, so an all-or-nothing copy would be
   * refused forever. One per slot; busy refuses (the caller retries).
   * A POST, which never gets to QMux, keeps its body and answer here. */
  u8               stage[QXSRV_OP_MAX];
  wired_wt_session sess;
  tlss             tls;
  qxrec_rx         rec;
  qxconn           qx;
  /** 1 once QMux runs over WebSocket: each record leaves as one binary
   * message with its Size dropped (draft-lcurley-qmux-websocket-01 4),
   * and a close drains until the peer's Close (6; RFC 6455 7.1.1). */
  int ws;
  /** poll(2) revents from the last qxsrv_poll_wait (see qxsrv.rdy). */
  u16 rev;
  /** WS_HEAD: request head bytes so far and wshs_parse's resume offset
   * (both 0 in a fresh slot). */
  usz head_n;
  usz head_scan;
  /** The native ALPN the subprotocol picked: an entry of qxsrv.ws_alpns. */
  wired_span ws_alpn;
  /** The GET request-target (path and query) the upgrade named: a view
   * into head, which no later phase rewrites, so its bound is
   * WSHS_HEAD_MAX (a longer head is refused 431). */
  wired_span ws_target;
  wsconn     wsc;
  /** POST: the request (views into head), its body bytes so far in
   * stage, and whether wt_origin_check accepted its Origin. */
  h1post post;
  usz    post_n;
  int    post_cors;
  u8     head[WSHS_HEAD_MAX];
  u8     rx[QXSRV_RX_BUF];
  u8     ctl[QXSRV_CTL_BUF];
  u8     tx[QXSRV_TX_BUF];
} qxsrv_conn;

/* Native ALPNs a WebSocket subprotocol can pick (wired_moqt_qx_alpns
 * lists 4); more moqt-NNqx ids than this are not offered over it. */
#define QXSRV_WS_ALPNS 8
/* Prefixes opt->qmux_proxy can list. */
#define QXSRV_PROXY_NETS 8
/* Cap on one POST answer's body: an SDP answer is under 8 KiB. */
#define QXSRV_POST_OUT 16384
/* The TLS ALPN list with " http/1.1" appended: the 4 moqt-NNqx ids of
 * wired_moqt_qx_alpns take 39 bytes. A longer qmux_alpns fails the start
 * when WebSocket is on. */
#define QXSRV_ALPN_LIST 128

/** The TCP side: listener, slots and the bounds taken from the opt.
 * views: ws_path=caller, ws_alpns=caller, post_path=caller */
typedef struct qxsrv {
  i64        lfd;  /**< listener fd, -1 when stopped or shutting down */
  int        live; /**< 1 between qxsrv_start and qxsrv_stop */
  qxsrv_conn conns[QXSRV_MAX_CONNS];
  u32        pending;
  u32        pending_max;
  u32        hs_timeout_ms;
  u32        tp_timeout_ms;
  u32        gen;     /**< last session generation handed out */
  u64        shut_ms; /**< shutdown hard-close time, 0 = running */
  /** 1 from a qxsrv_poll_wait until the next qxsrv_step: lrev and each
   * slot's rev then gate the accept and the reads. */
  int rdy;
  /** The listener's revents from that poll. */
  u16 lrev;
  /** The run's identity (cfg->id) for tlss. */
  sdrv_init_in id;
  tlss_cfg     tls;
  /** Our QX_TRANSPORT_PARAMETERS. */
  qxtp local;
  /** opt->qmux_ws_path, 0 when WebSocket is off. */
  const char* ws_path;
  /** The proxies of opt->qmux_proxy; proxy_n is 0 when it is off. */
  ipnet proxies[QXSRV_PROXY_NETS];
  usz   proxy_n;
  /** The native ALPNs of opt->qmux_alpns (moqt-NNqx minus "qx"). */
  wired_span ws_alpns[QXSRV_WS_ALPNS];
  usz        ws_n;
  /** opt->qmux_post_path, 0 when no POST is served; the handler. */
  const char*   post_path;
  wired_post_fn on_post;
  void*         on_post_ctx;
  /** tls.alpns when WebSocket or POST is on. */
  char alpn_list[QXSRV_ALPN_LIST];
  /** Events new QMux slots get; ctx is the slot. */
  const qxconn_ev* ev;
  /** The run's context (its callbacks), for the session bridge; it
   * outlives the TCP side (qxsrv_stop runs before the run returns). */
  const srvrun_cfg* cfg;
} qxsrv;

/* The running TCP side, or 0 when none is. */
qxsrv* qxsrv_active(void);

/* Bind opt->qmux_port (on ::) and arm the bounds; 0 when a
 * TCP side already runs or the bind fails. */
qxsrv* qxsrv_start(const srvrun_cfg* cfg, const wired_srvrun_opt* opt);

/* Close the listener and every slot; qxsrv_active() is 0 afterwards. */
void qxsrv_stop(qxsrv* q);

/* Close every slot (the listener stays). */
void qxsrv_close_all(qxsrv* q);

/* Put q's fds and poll(2) events into fds/events (at most cap); returns
 * the count. */
usz qxsrv_poll_set(const qxsrv* q, i64* fds, u16* events, usz cap);

/* One poll(2) over the UDP fds udp[0..n) and q's fds; timeout_us is cut
 * to q's next deadline. Keeps q's revents for the next qxsrv_step.
 * Returns poll's result. */
i64 qxsrv_poll_wait(
    qxsrv* q, const i64* udp, usz n, u64 timeout_us, u64 now_us);

/* Accept what is waiting and run the timers at now_ms. After a
 * qxsrv_poll_wait only the fds it flagged are accepted on or read. */
void qxsrv_step(qxsrv* q, const srvrun_cfg* cfg, u64 now_ms);

/* The earliest slot deadline, 0 when none. */
u64 qxsrv_next_deadline_ms(const qxsrv* q);

/* The qxconn event table new QMux slots get (ctx is the slot). */
void qxsrv_set_conn_ev(qxsrv* q, const qxconn_ev* ev);

/* 1 when s is the session of a live qxsrv slot still holding generation
 * gen (the wired_wt_session.gen it was handed out with). */
int qxsrv_owns(const wired_wt_session* s, u32 gen);

/* The slot holding s at generation gen, or 0 (not qxsrv's, or the slot
 * was reused). */
qxsrv_conn* qxsrv_conn_of(wired_wt_session* s, u32 gen);

/* Send data (and FIN) on sid: up to QXSRV_OP_MAX bytes are copied now,
 * into the ring when credit and room allow, else into the slot's stage
 * and drained like a view; a larger payload is held as a view the caller
 * keeps alive while qxsrv_stream_pending is 1. Returns 1 accepted, 0
 * refused (busy with a held view or the stage, not open: retry later). */
int qxsrv_send(qxsrv_conn* c, u64 sid, wired_span data, int fin);

/* 1 when a send of n bytes on a newly opened stream will be accepted. */
int qxsrv_send_room(const qxsrv_conn* c, usz n);

/* 1 while sid holds a view with unwritten bytes, or its last byte is
 * still in the ring; 0 after that. */
int qxsrv_stream_pending(const qxsrv_conn* c, u64 sid);

/* Close with an application CONNECTION_CLOSE (0x1d), then close_notify,
 * SHUT_WR and the drain (draft-ietf-quic-qmux-02 7.2). Returns 1 (also
 * when already closing or draining), or 0 when not open or the ring has
 * no room. */
int qxsrv_close(qxsrv_conn* c, u64 code, wired_span reason);

/* Process shutdown, called every step while the srvrun shutdown word is
 * set: the first call closes the listener, each QMux session (0x1d with
 * H3_NO_ERROR for h3qx, code 0 for moqt-NNqx; then Close 1001 over
 * WebSocket) and each handshake; after
 * QXSRV_DRAIN_MS every slot is closed. */
void qxsrv_shutdown(qxsrv* q, u64 now_ms);

/* 1 when q is 0 or has no slot left. */
int qxsrv_drained(const qxsrv* q);

/* The wired_server_wt_* ops on a QMux session (qxsrv_wt.c): srvrun's
 * public functions call these when qxsrv_wt_owns(s). Results follow the
 * raw-QUIC path's, a refusal (-1 or 0) being retried by the caller. */

/* 1 when s is an established session of a live qxsrv slot. A raw pointer
 * carries no generation of its own: s's gen is used, so a stale pointer
 * is caught only once its slot is freed; wired_wt_ref_get refuses one to
 * a reused slot. */
int qxsrv_wt_owns(wired_wt_session* s);

/* 1 when s is an established raw QMux session (moqt-NNqx or WebSocket:
 * no stream signal, no capsules); an h3qx WebTransport session is not
 * raw (draft-ietf-webtrans-http3-17 4.2/4.3: signal prefix present). */
int qxsrv_wt_raw(wired_wt_session* s);

/* 1 when s is the session of a live qxsrv slot in any state: a close of
 * one already closing or draining stays on qxsrv (qxsrv_wt_close). */
int qxsrv_wt_mine(wired_wt_session* s);

/* Open a stream and send p (and FIN when fin): its id, or -1. */
i64 qxsrv_wt_open(wired_wt_session* s, int bidi, wired_span p, int fin);

/* qxsrv_send: 1 taken, -1 refused (busy). */
int qxsrv_wt_send(wired_wt_session* s, u64 sid, wired_span p, int fin);

/* qxsrv_send on a stream the peer opened: 1 taken, 0 refused. */
int qxsrv_wt_reply(wired_wt_session* s, u64 sid, wired_span p, int fin);

/* FIN after sid's data (a held view still moving takes it): 1, or -1. */
int qxsrv_wt_fin(wired_wt_session* s, u64 sid);

/* RESET_STREAM / STOP_SENDING with code mapped as on raw QUIC: 1, or 0. */
int qxsrv_wt_reset(wired_wt_session* s, u64 sid, u32 code);
int qxsrv_wt_stop(wired_wt_session* s, u64 sid, u32 code);

/* Hold or release sid's receive credit: 1, or -1 for an unknown stream. */
int qxsrv_wt_hold(wired_wt_session* s, u64 sid, int hold);

/* One DATAGRAM, written now (no priority queue): 1, or 0. */
int qxsrv_wt_dgram(wired_wt_session* s, wired_span p);

/* qxsrv_close: 1, or 0. */
int qxsrv_wt_close(wired_wt_session* s, u32 code, wired_span reason);

/* qxsrv_stream_pending. */
int qxsrv_wt_inflight(wired_wt_session* s, u64 sid);

/* Bytes of sid not yet in the ring plus the ring bytes the socket has not
 * taken (the ring is shared by all streams and written in order). */
u64 qxsrv_wt_unsent(wired_wt_session* s, u64 sid);

/* Bytes the socket has taken since accept. */
u64 qxsrv_wt_sent(wired_wt_session* s);

#endif
