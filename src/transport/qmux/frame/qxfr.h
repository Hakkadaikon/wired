#ifndef TRANSPORT_QMUX_FRAME_QXFR_H
#define TRANSPORT_QMUX_FRAME_QXFR_H

/* QMux frame-type rules: which frame types a QMux record may carry
 * (draft-ietf-quic-qmux-02 4, 9). Classifies the type field only. */

#include "common/bytes/span/span.h"

/* QMux frame codepoints (draft-ietf-quic-qmux-02 13.1, provisional).
 * QX_TRANSPORT_PARAMETERS (4.2), on the wire ff 51 53 30 0d 0a 0d 0a. */
#define QXFR_TYPE_TP 0x3f5153300d0a0d0aULL
/* QX_PING request (4.3), on the wire f4 8c 67 52 9e f8 c7 bd. */
#define QXFR_TYPE_PING_REQ 0x348c67529ef8c7bdULL
/* QX_PING response (4.3), on the wire f4 8c 67 52 9e f8 c7 be. */
#define QXFR_TYPE_PING_RESP 0x348c67529ef8c7beULL

/* Either QX_PING type (4.3). */
static inline int qxfr_is_ping(u64 t) { return t - QXFR_TYPE_PING_REQ < 2; }

/* Verdict on one frame type. */
typedef enum {
  QXFR_OK = 0,      /* permitted in QMux */
  QXFR_FORBIDDEN,   /* QUIC v1 frame prohibited by 4 */
  QXFR_UNKNOWN,     /* unknown or not negotiated (RFC 9000 12.4) */
  QXFR_UNNEG_DGRAM, /* DATAGRAM without negotiation (RFC 9221 3) */
  QXFR_NONMINIMAL,  /* type not in its shortest encoding (RFC 9000 12.4) */
  QXFR_TRUNC        /* record ends inside the type field (3.2) */
} qxfr_class;

/* Extensions THIS endpoint advertised in its own transport parameters:
 * receipt of a frame is gated on our own advertisement (RFC 9221 3,
 * draft-ietf-quic-reliable-stream-reset-11 3), not on the peer's. */
typedef struct {
  int datagram;        /* max_datagram_frame_size sent, qmux-02 9.1 */
  int reset_stream_at; /* reset_stream_at sent, qmux-02 9.2 */
} qxfr_ext;

/* Decode the frame type at rec[off] into *type / *type_len (set whenever
 * the varint is complete) and classify it under ext. */
qxfr_class qxfr_type(
    wired_span rec, usz off, const qxfr_ext* ext, u64* type, usz* type_len);

/* Transport error code for a non-OK class: FRAME_ENCODING_ERROR (0x07) or
 * PROTOCOL_VIOLATION (0x0a); 0 for QXFR_OK; 0x07 for a value outside
 * qxfr_class. */
u64 qxfr_error(qxfr_class k);

/* Append a QX_PING frame (4.3): the request type, or the response type
 * when response is non-zero, then seq. Returns the bytes written, or 0
 * when out has no room or seq exceeds 2^62-1. */
usz qxping_put(wired_obuf* out, int response, u64 seq);

/* Decode a QX_PING frame at rec[*off]. Returns 1 and advances *off past
 * it, or 0 (and *off unchanged) when the type is not QX_PING or the
 * frame is truncated. */
int qxping_get(wired_span rec, usz* off, int* response, u64* seq);

#endif
