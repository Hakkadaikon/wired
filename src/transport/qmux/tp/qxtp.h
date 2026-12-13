#ifndef TRANSPORT_QMUX_TP_QXTP_H
#define TRANSPORT_QMUX_TP_QXTP_H

/* QX_TRANSPORT_PARAMETERS codec (draft-ietf-quic-qmux-02 4.2, 5): the
 * frame carrying RFC 9000 18 transport parameters, and their QMux
 * validation. Pure codec, no I/O. */

#include "common/bytes/span/span.h"

/* max_record_size transport parameter id (draft-ietf-quic-qmux-02 5.2,
 * 13.2), on the wire c5 71 c5 94 29 cd 08 45. */
#define QXTP_ID_MAX_RECORD 0x0571c59429cd0845ULL

/* Transport parameters QMux uses (draft-ietf-quic-qmux-02 5.1, 5.2, 9). */
typedef struct {
  u64 max_idle_timeout_ms;
  u64 initial_max_data;
  u64 initial_max_stream_data_bidi_local;
  u64 initial_max_stream_data_bidi_remote;
  u64 initial_max_stream_data_uni;
  u64 initial_max_streams_bidi;
  u64 initial_max_streams_uni;
  u64 max_record_size;
  /* 0 = not sent (RFC 9221 3) */
  u64 max_datagram_frame_size;
  /* reset_stream_at sent (draft-ietf-quic-reliable-stream-reset-11 3) */
  int reset_stream_at;
} qxtp;

/* Append one QX_TRANSPORT_PARAMETERS frame carrying tp to out: ids 0x01,
 * 0x04..0x09 and max_record_size always, 0x20 when non-zero, an empty 0x1d
 * when reset_stream_at is set. Returns the bytes written, or 0 when out
 * has no room, a value exceeds 2^62-1 or !qxtp_valid(tp). */
usz qxtp_put_frame(wired_obuf* out, const qxtp* tp);

/* Decode and validate the peer's Transport Parameters field into tp.
 * Absent parameters take their defaults (0; max_record_size 16382).
 * Returns 0, or TRANSPORT_PARAMETER_ERROR (0x08) for a malformed list, a
 * duplicate id (RFC 9000 7.4), a prohibited id (draft-ietf-quic-qmux-02
 * 5.1), initial_max_streams_* above 2^60 (RFC 9000 4.6), max_record_size
 * below 16382 (5.2) or a non-empty reset_stream_at. Unknown and reserved
 * ids are ignored, however many. *tp is undefined when the result is
 * non-zero. */
u64 qxtp_take(wired_span params, qxtp* tp);

/* 1 when tp is within the limits a receiver enforces: max_record_size at
 * least 16382 (draft-ietf-quic-qmux-02 5.2) and initial_max_streams_* at
 * most 2^60 (RFC 9000 4.6); else 0. */
int qxtp_valid(const qxtp* tp);

#endif
