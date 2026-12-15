#ifndef TRANSPORT_QMUX_CONN_QXCONN_IMPL_H
#define TRANSPORT_QMUX_CONN_QXCONN_IMPL_H

/* Shared between the qxconn*.c pieces; not part of the API. */

#include "transport/qmux/conn/qxconn.h"

/* Cursor over one received record. type/tl: the current frame's type and
 * the length of its type field. */
typedef struct {
  qxconn*     c;
  wired_span  rec;
  usz         off;
  u64         type;
  usz         tl;
  u64         now;
  wired_obuf* out;
} qxconn_rx;

/* Record the first transport error of a record; parsing stops. */
void qxconn_fail(qxconn* c, u64 err, u64 type);

/* Append the frames in f as one record bounded by the peer's
 * max_record_size. Returns 1, or 0 for no frames or no room. */
int qxconn_put_rec(const qxconn* c, wired_obuf* out, const wired_obuf* f);

/* Enter st (CLOSING or CLOSED) and report cause to the application. */
void qxconn_end(qxconn* c, int st, int cause, u64 code, wired_span reason);

/* Write the CONNECTION_CLOSE (0x1c) for the recorded error and close. */
void qxconn_error_close(qxconn* c, wired_obuf* out);

/* Frame handlers: QX_TRANSPORT_PARAMETERS (4.2), QX_PING (4.3) and
 * CONNECTION_CLOSE (7.3). */
void qxconn_rx_tp(qxconn_rx* r);
void qxconn_rx_ping(qxconn_rx* r);
void qxconn_rx_close(qxconn_rx* r);

/* The record bytes from r's cursor on. */
static inline const u8* qxconn_at(const qxconn_rx* r) {
  return r->rec.p + r->off;
}
static inline usz qxconn_left(const qxconn_rx* r) { return r->rec.n - r->off; }

/* Step past a frame its decoder consumed in n bytes; n == 0 (malformed or
 * truncated, 3.2) is FRAME_ENCODING_ERROR. Returns 1, or 0 on error. */
int qxconn_took(qxconn_rx* r, usz n);

/* A fresh slot for stream id with its initial credit, or 0 when all are
 * in use; a part this side never uses starts finished. */
qxconn_strm* qxconn_strm_new(qxconn* c, u64 id);

/* The slot of stream id, or 0. */
qxconn_strm* qxconn_strm_find(qxconn* c, u64 id);

/* The stream a received frame of type names, for its send (send=1) or
 * receive part. A wrong direction or our unopened stream is
 * STREAM_STATE_ERROR, a peer stream past the limit STREAM_LIMIT_ERROR (both
 * fail c); a new peer stream opens with every lower one (RFC 9000 2.1, 3.2,
 * 4.6). Returns 0 on error and for a closed stream (frame ignored). */
qxconn_strm* qxconn_strm_rx(qxconn* c, u64 id, int send, u64 type);

/* Free s once both parts are finished; a peer stream's slot goes back to
 * the peer through MAX_STREAMS. */
void qxconn_strm_gc(qxconn* c, qxconn_strm* s);

/* Our initial receive credit for stream id: its window. */
u64 qxconn_strm_win(const qxconn* c, u64 id);

/* Flow control state from our parameters (qxconn_init) and the peer's. */
void qxconn_fc_init(qxconn* c);
void qxconn_fc_ready(qxconn* c);

/* Write the credit due as one record: MAX_DATA, MAX_STREAMS and
 * MAX_STREAM_DATA of streams not held (RFC 9000 4.2). */
void qxconn_fc_flush(qxconn* c, wired_obuf* out);

/* A send of n bytes on s found no credit: STREAM_DATA_BLOCKED and/or
 * DATA_BLOCKED, once per limit value (RFC 9000 4.1). */
void qxconn_fc_blocked(qxconn* c, qxconn_strm* s, usz n, wired_obuf* out);

/* Stream and flow control frame handlers (RFC 9000 19.4-19.14). */
void qxconn_rx_stream(qxconn_rx* r);
void qxconn_rx_reset(qxconn_rx* r);
void qxconn_rx_stop(qxconn_rx* r);
void qxconn_rx_max_data(qxconn_rx* r);
void qxconn_rx_max_sd(qxconn_rx* r);
void qxconn_rx_max_streams(qxconn_rx* r);
void qxconn_rx_dblk(qxconn_rx* r);
void qxconn_rx_sdblk(qxconn_rx* r);
void qxconn_rx_sblk(qxconn_rx* r);

/* Writing is allowed: our parameters went out and the connection is open
 * (4.2). */
static inline int qxconn_can_write(const qxconn* c) {
  return c->started && c->st == QXCONN_ST_OPEN;
}

/* s can still send: known, not finished or reset, and writing allowed. */
static inline int qxconn_tx_ok(const qxconn* c, const qxconn_strm* s) {
  return s && !s->tx_done && qxconn_can_write(c);
}

/* The room in out after a reserved 2-byte record Size (empty when out is
 * full), and the record closed with its n frame bytes (0: nothing written,
 * returns 0). */
wired_mspan qxconn_rec_room(wired_obuf* out);
int         qxconn_rec_seal(wired_obuf* out, usz n);

/* DATAGRAM (RFC 9221 4) and RESET_STREAM_AT
 * (draft-ietf-quic-reliable-stream-reset-11 4) frame handlers. */
void qxconn_rx_dgram(qxconn_rx* r);
void qxconn_rx_rsa(qxconn_rx* r);

/* Encode s's reset into b: RESET_STREAM_AT when the peer advertised
 * reset_stream_at and rel > 0 (rel capped at the bytes written), else
 * RESET_STREAM. Returns the bytes written, or 0. */
usz qxconn_rsa_put(
    const qxconn* c, const qxconn_strm* s, u64 code, u64 rel, wired_mspan b);

/* Signal a peer reset whose Reliable Size has now been delivered. */
void qxconn_rsa_due(qxconn* c, qxconn_strm* s);

/* Write the RESET_STREAM answers to STOP_SENDING still owed (RFC 9000
 * 3.5); one that does not fit waits for the next call. */
void qxconn_stop_flush(qxconn* c, wired_obuf* out);

/* Answer the largest QX_PING request seen in the record, once (4.3). */
void qxconn_flush_ping(qxconn* c, wired_obuf* out);

#endif
