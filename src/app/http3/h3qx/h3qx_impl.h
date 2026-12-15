#ifndef APP_HTTP3_H3QX_H3QX_IMPL_H
#define APP_HTTP3_H3QX_H3QX_IMPL_H

/* Internal to h3qx (its h3qx*.c pieces). */

#include "app/http3/core/h3/frame.h"
#include "app/http3/core/h3conn/establish.h"
#include "app/http3/core/h3settings/control_settings.h"
#include "app/http3/h3qx/h3qx.h"
#include "app/http3/server/h3srv/control.h"
#include "app/http3/server/h3srv/peer.h"
#include "app/http3/server/h3srv/respond.h"
#include "app/qpack/qpack/error.h"
#include "common/bytes/util/bytes.h"

/* The empty CONNECTION_CLOSE reason every h3qx close carries. */
static inline wired_span h3qx_none(void) { return wired_span_of(0, 0); }

/* Buffer control-stream bytes; callers cap d to the free space. */
static inline void h3qx_ctrl_take(h3qx* h, wired_span d) {
  bytes_memcpy(h->ctrl + h->ctrl_n, d.p, d.n);
  h->ctrl_n += d.n;
}

/* Slide the parsed front off the control buffer, keeping the tail. */
static inline void h3qx_ctrl_drop(h3qx* h, usz used) {
  bytes_move_down(h->ctrl, h->ctrl + used, h->ctrl_n - used);
  h->ctrl_n -= used;
}

/* Post-SETTINGS control-stream bytes: frame heads are parsed (a
 * disallowed type is H3_FRAME_UNEXPECTED), ignorable payloads skipped
 * unbuffered (h3qx_ctrl_skip.c). Returns 0 once closed. */
int h3qx_ctrl_feed(h3qx* h, qxconn* c, wired_span d, wired_obuf* out);

/* Data (and FIN) on request stream sid; answers at FIN (h3qx_req.c). */
void h3qx_request(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out);

/* Frame the response into r's slot and send what the credit allows;
 * h3qx_tick sends the rest. A build failure closes c with
 * H3_INTERNAL_ERROR (h3qx_resp.c). */
void h3qx_respond(
    qxconn*     c,
    h3qx_req*   r,
    u16         status,
    const char* ct,
    wired_span  body,
    wired_obuf* out);

/* Send what the credit allows of r's held response (h3qx_respond's
 * slot), then finish a CONNECT whose 200 is out (h3qx_resp.c). */
void h3qx_resp_push(h3qx* h, qxconn* c, h3qx_req* r, wired_obuf* out);

/* Hold the 200 for a CONNECT that passed every gate in r's slot and send
 * it as the credit allows; no room for it, or an output that refuses it
 * though the credit allows, closes with H3_INTERNAL_ERROR
 * (h3qx_wt_end.c, -17 3.3). */
void h3qx_wt_open(
    h3qx*                       h,
    qxconn*                     c,
    h3qx_req*                   r,
    const wired_h3reqdrive_req* q,
    wired_obuf*                 out);

/* r's held 200 went out whole: establish the session and call
 * wt_on_session (h3qx_wt_end.c, -17 3.3); otherwise nothing. */
void h3qx_wt_sent(h3qx* h, h3qx_req* r);

/* Write the owed QPACK decoder-stream bytes -- Section Acknowledgments
 * and an Insert Count Increment (RFC 9204 4.4) -- onto our decoder
 * stream (h3qx.c). */
void h3qx_dec_flush(h3qx* h, qxconn* c, wired_obuf* out);

/* Data (and FIN) on client uni stream sid: classify by its first data,
 * feed the control and QPACK streams (h3qx_uni.c). */
void h3qx_uni(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out);

/* The peer reset uni stream sid: recycle its slot, or close when it was
 * a critical stream (h3qx_uni.c). */
void h3qx_uni_reset(h3qx* h, qxconn* c, u64 sid, wired_obuf* out);
/* The request / peer uni slot holding sid, 0 when none does. */
h3qx_req*      h3qx_req_find(h3qx* h, u64 sid);
h3qx_uni_slot* h3qx_uni_find(h3qx* h, u64 sid);

/* The first data on a new peer control stream (h3qx_ctrl.c). */
void h3qx_ctrl_new(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out);

/* Later data (and FIN) on the known control stream (h3qx_ctrl.c). */
void h3qx_ctrl_data(h3qx* h, qxconn* c, wired_span d, int fin, wired_obuf* out);

/* The peer reset request stream sid: its slot is dropped and a QPACK
 * Stream Cancellation queued (h3qx_req.c). */
void h3qx_abort_req(h3qx* h, qxconn* c, u64 sid, wired_obuf* out);

/* Decode the buffered request r against the connection's QPACK state
 * (h3qx_req.c). */
int h3qx_req_decode(h3qx* h, const h3qx_req* r, wired_h3reqdrive_req* req);

/* Latch WebTransport-relevant pairs of the peer's SETTINGS payload
 * (h3qx_wt.c, RFC 9297 2.1.1). */
void h3qx_wt_settings(h3qx* h, wired_span p);

/* A request before its FIN: once its HEADERS is whole, a WebTransport
 * Extended CONNECT is consumed and answered (h3qx_wt.c, RFC 9220 3). */
void h3qx_wt_try(h3qx* h, qxconn* c, h3qx_req* r, wired_obuf* out);
/* An established session on this connection (h3qx_wt_strm.c). */
int h3qx_wt_live(const h3qx* h);

/* Peer stream data: 1 when sid is (or just opened as) a WebTransport
 * stream or the CONNECT stream, consumed here (h3qx_wt.c,
 * draft-ietf-webtrans-http3-17 4.2/4.3); 0 leaves it to HTTP/3. */
int h3qx_wt_stream(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out);

#endif
