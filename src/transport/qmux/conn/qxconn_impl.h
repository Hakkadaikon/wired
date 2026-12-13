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

/* Answer the largest QX_PING request seen in the record, once (4.3). */
void qxconn_flush_ping(qxconn* c, wired_obuf* out);

#endif
