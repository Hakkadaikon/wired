#ifndef TRANSPORT_QMUX_REC_QXREC_H
#define TRANSPORT_QMUX_REC_QXREC_H

/* QMux Record codec (draft-ietf-quic-qmux-02 3.2): Record = Size (i) +
 * Frames (Size bytes). Pure byte codec, no I/O. */

#include "common/bytes/span/span.h"

/* max_record_size default when the peer omits it (draft-ietf-quic-qmux-02
 * 5.2). */
#define QXREC_DEFAULT_SIZE 16382u
/* Own advertised max_record_size: a 16382-byte record plus its 2-byte Size
 * fills exactly one 2^14-byte TLS plaintext record (RFC 8446 5.1). */
#define QXREC_MAX 16382u
/* Receive buffer: one record of QXREC_MAX plus room for an 8-byte Size. */
#define QXREC_BUF (QXREC_MAX + 8)

/* Called once per complete record with its Frames (empty records are not
 * reported). The span points into the receiver and is valid only during
 * the call. Return 0 to stop feeding. */
typedef int (*qxrec_on_rec)(void* ctx, wired_span frames);

/* Receiver state. buf holds the Size bytes while !size_known, then the
 * Frames gathered so far (have bytes of size). empty counts Size-0
 * records (abuse accounting). */
typedef struct {
  u8  buf[QXREC_BUF];
  usz have;
  u64 size;
  int size_known;
  u64 limit;
  u64 empty;
} qxrec_rx;

/* Reset r. own_max must be the max_record_size this endpoint advertised:
 * at least the 16382 default (a lower value is not allowed on the wire,
 * draft-ietf-quic-qmux-02 5.2) and at most QXREC_MAX (the buffer). Returns
 * 1 ok, 0 for an own_max outside that range (r then accepts only Size 0). */
int qxrec_rx_init(qxrec_rx* r, u64 own_max);

/* Consume in, calling cb for every complete record. Returns 1 ok, 0 when a
 * Size exceeds the own limit (FRAME_ENCODING_ERROR, rejected before any
 * Frames byte is buffered) or cb returned 0. */
int qxrec_feed(qxrec_rx* r, wired_span in, qxrec_on_rec cb, void* ctx);

/* Append one record carrying frames to out. Returns the bytes written, or
 * 0 when frames is empty (a record carries one or more frames, 3.2),
 * frames.n > peer_max (the peer's max_record_size) or out has no room. */
usz qxrec_put(wired_obuf* out, wired_span frames, u64 peer_max);

#endif
