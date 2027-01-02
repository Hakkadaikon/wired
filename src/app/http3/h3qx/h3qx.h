#ifndef APP_HTTP3_H3QX_H3QX_H
#define APP_HTTP3_H3QX_H3QX_H

/* HTTP/3 over QMux (draft-kazuho-httpbis-http3-over-qmux-00, RFC 9114):
 * one server-side HTTP/3 connection riding a qxconn's streams. The
 * control and QPACK streams and the SETTINGS exchange live here; request
 * buffering in h3qx_req.c, responses in h3qx_resp.c, WebTransport in
 * h3qx_wt.c. */

#include "app/http3/core/h3/control.h"
#include "app/http3/core/h3/pushid.h"
#include "app/http3/core/h3run/settings_seq.h"
#include "app/http3/server/h3srv/state.h"
#include "app/http3/server/srvrun/srvrun_impl_cfg.h"
#include "app/webtransport/session/session/session.h"
#include "transport/qmux/conn/qxconn.h"

/* draft-kazuho-httpbis-http3-over-qmux-00 4.1 defines only h3qx-01 (over
 * QMux draft -01); this id is self-defined for draft-ietf-quic-qmux-02,
 * the version src/transport/qmux tracks. Bare "h3qx" is reserved for the
 * published RFC (4) and is never offered or selected. */
#define H3QX_ALPN "h3qx-02"

/* Request streams held at once; also the connection's advertised
 * initial_max_streams_bidi, so the peer can never hold more requests
 * open than there are slots. */
#define H3QX_REQS 4
/* Critical peer uni streams (control + QPACK encoder + decoder); their
 * slots never recycle. */
#define H3QX_UNIS 3
/* Room for ignorable peer uni streams beyond the critical three: real
 * clients open reserved (grease) streams (RFC 9114 6.2.3). Their slots
 * recycle at FIN/reset, and the advertised initial_max_streams_uni is
 * H3QX_UNIS + H3QX_UNIS_EXTRA, so open streams never outnumber slots. */
#define H3QX_UNIS_EXTRA 5
/* One buffered request stream: its HEADERS is bounded by the advertised
 * SETTINGS_MAX_FIELD_SECTION_SIZE (WIRED_H3_MAX_FIELD_SECTION, 10240),
 * leaving ~6 KiB for a body; also the advertised
 * initial_max_stream_data_bidi_remote. A longer request is answered 413
 * (RFC 9110 15.5.14). */
#define H3QX_REQ_BUF 16384
/* The peer's control stream head: its type varint plus the first
 * (SETTINGS) frame; our own control head is at most
 * H3SETTINGS_CONTROL_STREAM_MAX (96) bytes. Later frames never
 * accumulate here: their payloads are skipped unbuffered (RFC 9114
 * 7.2.8 lets every post-SETTINGS frame we receive be ignored).
 * shortcut: a first SETTINGS frame over this closes with
 * H3_EXCESSIVE_LOAD; raise it if a real peer ever sends one. */
#define H3QX_CTRL_BUF 512
/* One response body round (wired_http_exchange.body).
 * shortcut: multi-round responses (x.more) are answered 501; add rounds
 * when an h3qx application needs a larger body. */
#define H3QX_BODY_MAX 8192

/** One buffered request stream (client bidi), decoded at FIN; then its
 * framed response, sent as the stream credit allows (h3qx_tick). */
typedef struct {
  u64 sid;
  usz n;    /**< bytes buffered (request, then response) */
  usz off;  /**< response bytes sent */
  u8  used; /**< slot taken */
  u8  over; /**< past H3QX_REQ_BUF: the rest dropped, 413 at FIN */
  u8  resp; /**< buf holds the response waiting to be sent */
  u8  stop; /**< STOP_SENDING seen: dropped at FIN, never served */
  /** looked at as a WebTransport CONNECT once its HEADERS was whole */
  u8 looked;
  /** buf holds a CONNECT's held 200 (no FIN), its path and token behind */
  u8 wt;
  u8 buf[H3QX_REQ_BUF];
} h3qx_req;

/** One tracked peer uni stream. kept: a critical stream (control/QPACK)
 * whose slot never recycles; others free at FIN or reset. */
typedef struct {
  u64 sid;
  u8  used;
  u8  kept;
} h3qx_uni_slot;

/* WebTransport streams the peer may open in each direction, credit beside
 * the HTTP/3 streams': qxconn caps a peer's streams at
 * QXCONN_PEER_STREAMS_MAX (100, the MoQT-over-QMux value), so WT gets
 * what the critical and grease uni slots leave. */
#define H3QX_WT_STREAMS (QXCONN_PEER_STREAMS_MAX - H3QX_UNIS - H3QX_UNIS_EXTRA)
/* Peer WebTransport streams tracked at once: both directions' credit. */
#define H3QX_WT_SIDS ((usz)2 * H3QX_WT_STREAMS)

/** One peer WebTransport stream routed to the session (h3qx_wt.c); the
 * slot recycles at FIN or reset. */
typedef struct {
  u64 sid;
  u8  used;
} h3qx_wt_strm;

/** One HTTP/3-over-QMux server connection; h3qx_init resets it.
 * views: http_ctx=caller, wtcfg=env, wt_sess=slot */
typedef struct {
  wired_h3srv_state h3;
  /** the application responder; 0 answers every request 501 */
  wired_http_handler http;
  void*              http_ctx;
  /** wired_http_exchange.peer of every request; set after h3qx_init */
  sockaddr peer;
  u64      ctrl_sid;  /**< peer control stream, once ctrl_known */
  u64      dec_sid;   /**< our QPACK decoder stream (acks) */
  u64      enc_off;   /**< peer encoder stream bytes fed */
  u64      pdec_off;  /**< peer decoder stream bytes fed */
  u64      ctrl_skip; /**< ignorable control frame bytes left */
  /** peer uni streams, classified by each sid's first data (any order) */
  h3qx_uni_slot unis[H3QX_UNIS + H3QX_UNIS_EXTRA];
  int           ctrl_known;
  /** RFC 9114 7.2.4: the peer's single SETTINGS, accepted first */
  h3_settings_state ctrl_seq;
  /** RFC 9114 5.2: the peer's GOAWAY ids (srvloop's h3_control rule) */
  h3_control ctrl_goaway;
  /** RFC 9114 7.2.7: the peer's MAX_PUSH_ID (h3_push_set_max) */
  h3_push_state ctrl_push;
  usz           ctrl_n;
  u8            ctrl[H3QX_CTRL_BUF];
  h3qx_req      reqs[H3QX_REQS];
  /** WebTransport (h3qx_wt.c): the driver's run context and its slot's
   * one session; wtcfg == 0 leaves WebTransport off. */
  const srvrun_cfg* wtcfg;
  wired_wt_session* wt_sess;
  u8                peer_dgram; /**< peer SETTINGS_H3_DATAGRAM == 1 */
  u8                wt_known;   /**< wt_sid holds the CONNECT stream */
  u64               wt_sid;
  /** lengths of the path and token behind the held 200 (h3qx_req.wt) */
  usz          wt_path_n;
  usz          wt_tok_n;
  h3qx_wt_strm wt_strm[H3QX_WT_SIDS];
} h3qx;

/* Reset h. http (with its http_ctx) answers requests; 0 answers 501. */
void h3qx_init(h3qx* h, wired_http_handler http, void* http_ctx);

/* Open our control stream (type 0x00 then SETTINGS, RFC 9114 6.2.1) and
 * the QPACK encoder/decoder streams (RFC 9204 4.2) on c; call once c is
 * open (the peer's QX_TRANSPORT_PARAMETERS seen). wt advertises
 * WebTransport in the SETTINGS (h3conn_open_control). Returns 1, or 0
 * when a stream could not be opened or out lacks room. */
int h3qx_start(h3qx* h, qxconn* c, int wt, wired_obuf* out);

/* Stream data from c's on_stream: classify peer streams (RFC 9114 6.2),
 * apply QPACK encoder instructions in arrival order (RFC 9204 4.2;
 * draft-kazuho-httpbis-http3-over-qmux-00 3.1: a decoder over QMux is
 * never blocked), buffer requests and answer them at FIN (h3qx_req.c).
 * Protocol errors close c (0x1d). Returns 1 while the connection is
 * open, 0 once it is closing. */
int h3qx_on_stream(
    h3qx* h, qxconn* c, u64 sid, wired_span data, int fin, wired_obuf* out);

/* The peer reset request stream sid: drop its slot and queue a QPACK
 * Stream Cancellation (RFC 9204 4.4.2). Non-request sids are ignored. */
void h3qx_abort(h3qx* h, qxconn* c, u64 sid, wired_obuf* out);

/* Send more of each unfinished response as credit and room allow; call
 * every step. */
void h3qx_tick(h3qx* h, qxconn* c, wired_obuf* out);

/* The peer sent STOP_SENDING on request stream sid (RFC 9000 3.5; qxconn
 * answers with RESET_STREAM): a waiting response is dropped, and a
 * request still arriving is never served. */
void h3qx_stop(h3qx* h, u64 sid);

/* WebTransport over this connection (h3qx_wt.c,
 * draft-ietf-webtrans-http3-17): serve Extended CONNECT against cfg's
 * wt_* callbacks, with sess (the driver slot's) as the one session. */
void h3qx_wt_enable(h3qx* h, const srvrun_cfg* cfg, wired_wt_session* sess);

/* The peer reset (stop 0), or sent STOP_SENDING on (stop 1), sid: 1
 * when sid was the session's (the app told through wt_on_stream_reset),
 * 0 hands it back to HTTP/3. Resetting the CONNECT stream ends the
 * session (closes c). */
int h3qx_wt_reset(
    h3qx* h, qxconn* c, u64 sid, u64 code, int stop, wired_obuf* out);

/* A received DATAGRAM frame: quarter stream id checked and stripped
 * (RFC 9297 2.1), the payload to wt_on_datagram. */
void h3qx_wt_dgram(h3qx* h, wired_span d);

/* wired_server_wt_close_session: WT_CLOSE_SESSION with code and msg and
 * FIN on the CONNECT stream, then the connection closes with
 * H3_NO_ERROR. 0 when no session is live. */
int h3qx_wt_end(h3qx* h, qxconn* c, u32 code, wired_span msg, wired_obuf* out);

/* The connection ended: wt_on_session_close once for an established
 * session, whatever the cause. */
void h3qx_wt_close(h3qx* h);

#endif
