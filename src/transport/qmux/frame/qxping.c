#include "common/bytes/varint/varint.h"
#include "transport/qmux/frame/qxfr.h"

/* QX_PING codec (draft-ietf-quic-qmux-02 4.3): Type (request ...bd or
 * response ...be) + Sequence Number (i). */

static int qxping_take_type(wired_span rec, usz* o, u64* t) {
  return varint_take(rec, o, t) && qxfr_is_ping(*t);
}

usz qxping_put(wired_obuf* out, int response, u64 seq) {
  usz vl   = varint_len(seq);
  usz need = 8 + vl;
  if (vl == 0 || !obuf_fits(out, need)) {
    return 0;
  }
  out->len +=
      varint_encode(out->p + out->len, QXFR_TYPE_PING_REQ + (response != 0));
  out->len += varint_encode(out->p + out->len, seq);
  return need;
}

int qxping_get(wired_span rec, usz* off, int* response, u64* seq) {
  usz o = *off;
  u64 t = 0;
  if (!qxping_take_type(rec, &o, &t) || !varint_take(rec, &o, seq)) {
    return 0;
  }
  *response = t == QXFR_TYPE_PING_RESP;
  *off      = o;
  return 1;
}
