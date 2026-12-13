#include "app/datagram/datagram/datagram.h"
#include "common/bytes/util/num.h"
#include "common/diag/error/error.h"
#include "transport/qmux/conn/qxconn_impl.h"
#include "transport/qmux/rec/qxrec.h"

/* QMux DATAGRAM frames (RFC 9221 3-5; draft-ietf-quic-qmux-02 9.1). */

/* 9.1: the frame is bounded by the peer's max_datagram_frame_size and by
 * the record (QXREC_MAX keeps the Size at 2 bytes); a lone 0x30 frame
 * spends one byte on its type. */
usz qxconn_dgram_max(const qxconn* c) {
  u64 m = u64_min(
      u64_min(c->peer.max_datagram_frame_size, c->peer.max_record_size),
      QXREC_MAX);
  return m ? (usz)m - 1 : 0;
}

/* RFC 9221 3: only after a non-zero max_datagram_frame_size. */
static int qxconn_dg_ok(const qxconn* c, usz n) {
  return qxconn_can_write(c) && c->peer.max_datagram_frame_size != 0 &&
         n <= qxconn_dgram_max(c);
}

/* One record holding one 0x30 frame that runs to the record end (RFC 9221
 * 4), encoded straight into out. */
int qxconn_send_dgram(qxconn* c, wired_span payload, wired_obuf* out) {
  datagram_frame f = {payload.n, payload.p};
  usz            n;
  if (!qxconn_dg_ok(c, payload.n)) {
    return 0;
  }
  n = datagram_encode(qxconn_rec_room(out), &f, 0);
  return qxconn_rec_seal(out, n);
}

/* RFC 9221 3: a frame larger than our max_datagram_frame_size is
 * PROTOCOL_VIOLATION; one we never advertised qxfr already refused. */
void qxconn_rx_dgram(qxconn_rx* r) {
  datagram_frame f = {0, 0};
  usz            n = datagram_decode(qxconn_at(r), qxconn_left(r), &f);
  if (!qxconn_took(r, n)) {
    return;
  }
  if (n > r->c->local.max_datagram_frame_size) {
    qxconn_fail(r->c, ERR_PROTOCOL_VIOLATION, r->type);
    return;
  }
  r->c->ev->on_datagram(r->c->ctx, wired_span_of(f.data, (usz)f.length));
}
