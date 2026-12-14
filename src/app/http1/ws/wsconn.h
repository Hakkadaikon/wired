#ifndef APP_HTTP1_WS_WSCONN_H
#define APP_HTTP1_WS_WSCONN_H

#include "app/http1/ws/wsfr.h"
#include "transport/qmux/mon/qxmon.h"
#include "transport/qmux/rec/qxrec.h"

/** @file
 * The server side of an open WebSocket connection (RFC 6455 5.4, 5.5, 7):
 * client frames in, whole binary messages out to a callback, Pong, Close
 * echo and the failure Close written back. Text messages are refused
 * (draft-lcurley-qmux-websocket-01 4.1). */

/** Pings allowed per 10 s before Close 1008: the QX_PING limit
 * (draft-lcurley-qmux-websocket-01 7), counted by the same qxmon window. */
#define WSCONN_PING_PER_10S QXMON_PING_PER_10S
/** Message buffer: one QMux record's Frames at our max_record_size
 * (draft-lcurley-qmux-websocket-01 4). */
#define WSCONN_MSG_CAP QXREC_MAX
/** What one wsconn_feed writes at most: a Pong of 125 bytes and a 4-byte
 * Close, with their 2-byte headers. */
#define WSCONN_OUT_MAX 136

/** Connection state; set up with wsconn_init. About 16.5 KiB: keep it in
 * static or slot storage. */
typedef struct {
  u64      max_msg; /**< largest message accepted, at most WSCONN_MSG_CAP */
  wsfr_hdr h;       /**< the frame being received, once hn is 0 */
  u64      got;     /**< payload bytes of h received */
  usz      hn;      /**< header bytes gathered in hb */
  usz      msg_n;   /**< bytes of the message in progress */
  u8       hb[WSFR_HDR_MAX];
  u8       inp;      /**< 1 while h's payload is being received */
  u8       op;       /**< opcode of the message in progress, 0 for none */
  u8       closed;   /**< our Close was sent or is due */
  u8       peer;     /**< the peer's Close was received */
  u8       pong;     /**< a Pong of pong_n bytes of pong_b is due */
  u16      fail;     /**< the status code we failed with, 0 for none */
  u16      echo;     /**< the Close code to write; 0 for an empty body */
  u8       echo_due; /**< the Close is still to be written */
  u8       pong_n;
  u8       ctl[WSFR_CTL_MAX];
  u8       pong_b[WSFR_CTL_MAX];
  qxmon    mon; /**< the Ping window */
  u8       msg[WSCONN_MSG_CAP];
} wsconn;

/** Reset w for a fresh connection; max_msg is clamped to
 * WSCONN_MSG_CAP. */
void wsconn_init(wsconn* w, u64 max_msg);

/** Consume client bytes in (any split). Each complete binary message goes
 * to on_msg (its result is ignored; the span is valid during the call);
 * out receives the Pong for the latest Ping and, once the peer's Close
 * arrives or the client breaks the protocol, the Close (w->fail then holds
 * its code: 1002, 1003, 1007, 1008 or 1009). Once our Close is out,
 * input is read only for the peer's Close (w->peer): messages are dropped
 * and Pings unanswered. Nothing is read after a failure or the peer's
 * Close. out should offer WSCONN_OUT_MAX bytes.
 *
 * @return 1 while open, 0 once closed */
int wsconn_feed(
    wsconn*     w,
    wired_span  in,
    wired_obuf* out,
    int (*on_msg)(void* ctx, wired_span msg),
    void* ctx,
    u64   now_ms);

/** Start the closing handshake with code (RFC 6455 7.1.2); a Pong still
 * due is dropped.
 *
 * @return bytes written, or 0 when already closed or out has no room */
usz wsconn_close(wsconn* w, u16 code, wired_obuf* out);

#endif
