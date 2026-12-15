#ifndef APP_HTTP3_H3QX_H3QX_H
#define APP_HTTP3_H3QX_H3QX_H

/* HTTP/3 over QMux (draft-kazuho-httpbis-http3-over-qmux-00, RFC 9114):
 * one server-side HTTP/3 connection riding a qxconn's streams. The
 * control and QPACK streams and the SETTINGS exchange live here; request
 * buffering in h3qx_req.c, responses in h3qx_resp.c. */

#include "app/http3/core/h3run/settings_seq.h"
#include "app/http3/server/h3srv/state.h"
#include "app/http3/server/srvrun/srvrun.h"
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
  u8  buf[H3QX_REQ_BUF];
} h3qx_req;

/** One tracked peer uni stream. kept: a critical stream (control/QPACK)
 * whose slot never recycles; others free at FIN or reset. */
typedef struct {
  u64 sid;
  u8  used;
  u8  kept;
} h3qx_uni_slot;

/** One HTTP/3-over-QMux server connection; h3qx_init resets it.
 * views: http_ctx=caller */
typedef struct {
  wired_h3srv_state h3;
  /** the application responder; 0 answers every request 501 */
  wired_http_handler http;
  void*              http_ctx;
  u64                ctrl_sid;  /**< peer control stream, once ctrl_known */
  u64                dec_sid;   /**< our QPACK decoder stream (acks) */
  u64                enc_off;   /**< peer encoder stream bytes fed */
  u64                pdec_off;  /**< peer decoder stream bytes fed */
  u64                ctrl_skip; /**< ignorable control frame bytes left */
  /** peer uni streams, classified by each sid's first data (any order) */
  h3qx_uni_slot unis[H3QX_UNIS + H3QX_UNIS_EXTRA];
  int           ctrl_known;
  /** RFC 9114 7.2.4: the peer's single SETTINGS, accepted first */
  h3_settings_state ctrl_seq;
  usz               ctrl_n;
  u8                ctrl[H3QX_CTRL_BUF];
  h3qx_req          reqs[H3QX_REQS];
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

#endif
