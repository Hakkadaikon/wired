#include "common/bytes/util/num.h"
#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/flowctl.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* Received flow control frames (draft-ietf-quic-qmux-02 12.2; RFC 9000
 * 4.1, 4.6, 19.9-19.14). */

/* RFC 9000 19.11, 19.14: a stream count above 2^60 is malformed. */
#define QXCONN_STREAMS_CAP (1ULL << 60)

/* RFC 9000 4.1: a lower limit is ignored; 12.2: tiny raises are counted. */
static void qxconn_raise(qxconn_rx* r, u64* lim, u64 v) {
  if (v <= *lim) {
    return;
  }
  if (!qxmon_credit(&r->c->mon, v - *lim, r->now)) {
    qxconn_fail(r->c, ERR_PROTOCOL_VIOLATION, r->type);
    return;
  }
  *lim = v;
}

void qxconn_rx_max_data(qxconn_rx* r) {
  data_frame f = {0};
  if (qxconn_took(r, max_data_decode(qxconn_at(r), qxconn_left(r), &f))) {
    qxconn_raise(r, &r->c->tx_max_data, f.value);
  }
}

void qxconn_rx_max_sd(qxconn_rx* r) {
  stream_data_frame f = {0};
  qxconn_strm*      s;
  if (!qxconn_took(
          r, max_stream_data_decode(qxconn_at(r), qxconn_left(r), &f))) {
    return;
  }
  s = qxconn_strm_rx(r->c, f.stream_id, 1, r->type);
  if (s) {
    qxconn_raise(r, &s->tx_max, f.value);
  }
}

/* Decode MAX_STREAMS or STREAMS_BLOCKED; a count over 2^60 is
 * FRAME_ENCODING_ERROR. Returns 1 ok. */
static int qxconn_streams_take(
    qxconn_rx* r,
    usz (*dec)(const u8*, usz, streams_frame*),
    streams_frame* f) {
  if (!qxconn_took(r, dec(qxconn_at(r), qxconn_left(r), f))) {
    return 0;
  }
  if (f->max_streams > QXCONN_STREAMS_CAP) {
    qxconn_fail(r->c, ERR_FRAME_ENCODING_ERROR, r->type);
    return 0;
  }
  return 1;
}

void qxconn_rx_max_streams(qxconn_rx* r) {
  streams_frame f = {0};
  if (qxconn_streams_take(r, max_streams_decode, &f)) {
    r->c->own_max[f.uni] = u64_max(r->c->own_max[f.uni], f.max_streams);
  }
}

/* The BLOCKED frames are informational: validated, then dropped. */
void qxconn_rx_dblk(qxconn_rx* r) {
  data_frame f = {0};
  qxconn_took(r, data_blocked_decode(qxconn_at(r), qxconn_left(r), &f));
}

void qxconn_rx_sdblk(qxconn_rx* r) {
  stream_data_frame f = {0};
  if (qxconn_took(
          r, stream_data_blocked_decode(qxconn_at(r), qxconn_left(r), &f))) {
    qxconn_strm_rx(r->c, f.stream_id, 0, r->type);
  }
}

void qxconn_rx_sblk(qxconn_rx* r) {
  streams_frame f = {0};
  qxconn_streams_take(r, streams_blocked_decode, &f);
}
