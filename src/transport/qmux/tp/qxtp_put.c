#include "common/bytes/util/bytes.h"
#include "common/bytes/varint/varint.h"
#include "tls/ext/tparam/tparam.h"
#include "tls/ext/tparam/tpblob.h"
#include "transport/qmux/frame/qxfr.h"
#include "transport/qmux/tp/qxtp.h"

/* QX_TRANSPORT_PARAMETERS encoder (draft-ietf-quic-qmux-02 4.2, 5). */

/* Own Transport Parameters field. Worst case 99 bytes: 7 one-byte ids
 * (0x01, 0x04..0x09) at 1 + 1 + 8, max_record_size at 8 + 1 + 8, 0x20 at
 * 1 + 1 + 8 and an empty 0x1d at 2. */
#define QXTP_PARAMS_MAX 128

static wired_obuf qxtp_tail(const wired_obuf* o) {
  return obuf_of(o->p + o->len, o->cap - o->len);
}

static int qxtp_put_int(wired_obuf* o, u64 id, u64 v) {
  wired_obuf t = qxtp_tail(o);
  usz        w = tparam_put_int(&t, id, v);
  o->len += w;
  return w != 0;
}

static int qxtp_put_ints(wired_obuf* o, const qxtp* tp) {
  const u64 kv[][2] = {
      {TP_MAX_IDLE_TIMEOUT, tp->max_idle_timeout_ms},
      {TP_INITIAL_MAX_DATA, tp->initial_max_data},
      {TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
       tp->initial_max_stream_data_bidi_local},
      {TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
       tp->initial_max_stream_data_bidi_remote},
      {TP_INITIAL_MAX_STREAM_DATA_UNI, tp->initial_max_stream_data_uni},
      {TP_INITIAL_MAX_STREAMS_BIDI, tp->initial_max_streams_bidi},
      {TP_INITIAL_MAX_STREAMS_UNI, tp->initial_max_streams_uni},
      {QXTP_ID_MAX_RECORD, tp->max_record_size},
  };
  int ok = 1;
  for (usz i = 0; i < sizeof kv / sizeof kv[0]; i++) {
    ok &= qxtp_put_int(o, kv[i][0], kv[i][1]);
  }
  return ok;
}

/* reset_stream_at is empty-valued: presence is the signal
 * (draft-ietf-quic-reliable-stream-reset-11 3). */
static int qxtp_put_ext(wired_obuf* o, const qxtp* tp) {
  int ok = 1;
  if (tp->max_datagram_frame_size) {
    ok &= qxtp_put_int(
        o, TP_MAX_DATAGRAM_FRAME_SIZE, tp->max_datagram_frame_size);
  }
  if (tp->reset_stream_at) {
    wired_obuf t = qxtp_tail(o);
    usz        w = tparam_put_blob(&t, TP_RESET_STREAM_AT, wired_span_of(0, 0));
    o->len += w;
    ok &= w != 0;
  }
  return ok;
}

/* Our own limits are checked as the peer will check them (5.2; RFC 9000
 * 4.6). */
static int qxtp_put_params(wired_obuf* p, const qxtp* tp) {
  if (!qxtp_valid(tp) || !qxtp_put_ints(p, tp)) {
    return 0;
  }
  return qxtp_put_ext(p, tp);
}

/* Frame = Type (i) + Length (i) + Transport Parameters
 * (draft-ietf-quic-qmux-02 4.2). */
usz qxtp_put_frame(wired_obuf* out, const qxtp* tp) {
  u8         pb[QXTP_PARAMS_MAX];
  wired_obuf p = obuf_of(pb, sizeof pb);
  usz        need;
  if (!qxtp_put_params(&p, tp)) {
    return 0;
  }
  need = 8 + varint_len(p.len) + p.len;
  if (!obuf_fits(out, need)) {
    return 0;
  }
  out->len += varint_encode(out->p + out->len, QXFR_TYPE_TP);
  out->len += varint_encode(out->p + out->len, p.len);
  bytes_memcpy(out->p + out->len, pb, p.len);
  out->len += p.len;
  return need;
}
