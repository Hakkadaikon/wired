#include "transport/qmux/frame/qxfr.h"

#include "common/bytes/varint/varint.h"
#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/dispatch.h"

/* Verdict per QUIC frame kind (frame_classify) under
 * draft-ietf-quic-qmux-02 4: PING, ACK, CRYPTO, NEW_TOKEN,
 * NEW/RETIRE_CONNECTION_ID, PATH_CHALLENGE, PATH_RESPONSE and HANDSHAKE_DONE
 * are prohibited. DATAGRAM (9.1) and RESET_STREAM_AT (9.2) hold their
 * un-negotiated verdict; qxfr_kind_class opens them. */
static const u8 qxfr_by_kind[] = {
    [FK_UNKNOWN]              = QXFR_UNKNOWN,
    [FK_PADDING]              = QXFR_OK,
    [FK_PING]                 = QXFR_FORBIDDEN,
    [FK_ACK]                  = QXFR_FORBIDDEN,
    [FK_RESET_STREAM]         = QXFR_OK,
    [FK_STOP_SENDING]         = QXFR_OK,
    [FK_CRYPTO]               = QXFR_FORBIDDEN,
    [FK_NEW_TOKEN]            = QXFR_FORBIDDEN,
    [FK_STREAM]               = QXFR_OK,
    [FK_MAX_DATA]             = QXFR_OK,
    [FK_MAX_STREAM_DATA]      = QXFR_OK,
    [FK_MAX_STREAMS]          = QXFR_OK,
    [FK_DATA_BLOCKED]         = QXFR_OK,
    [FK_STREAM_DATA_BLOCKED]  = QXFR_OK,
    [FK_STREAMS_BLOCKED]      = QXFR_OK,
    [FK_NEW_CONNECTION_ID]    = QXFR_FORBIDDEN,
    [FK_RETIRE_CONNECTION_ID] = QXFR_FORBIDDEN,
    [FK_PATH_CHALLENGE]       = QXFR_FORBIDDEN,
    [FK_PATH_RESPONSE]        = QXFR_FORBIDDEN,
    [FK_CONNECTION_CLOSE]     = QXFR_OK,
    [FK_HANDSHAKE_DONE]       = QXFR_FORBIDDEN,
    [FK_DATAGRAM]             = QXFR_UNNEG_DGRAM,
    [FK_RESET_STREAM_AT]      = QXFR_UNKNOWN,
    /* RFC 10069 4 frames: not in QMux */
    [FK_PATH_ACK]                  = QXFR_UNKNOWN,
    [FK_PATH_ABANDON]              = QXFR_UNKNOWN,
    [FK_PATH_STATUS_BACKUP]        = QXFR_UNKNOWN,
    [FK_PATH_STATUS_AVAILABLE]     = QXFR_UNKNOWN,
    [FK_PATH_NEW_CONNECTION_ID]    = QXFR_UNKNOWN,
    [FK_PATH_RETIRE_CONNECTION_ID] = QXFR_UNKNOWN,
    [FK_MAX_PATH_ID]               = QXFR_UNKNOWN,
    [FK_PATHS_BLOCKED]             = QXFR_UNKNOWN,
    [FK_PATH_CIDS_BLOCKED]         = QXFR_UNKNOWN,
};
/* qxfr_by_kind and on[] are indexed by frame_classify(): a new frame_kind
 * must get a verdict here before it can be read out of bounds. */
_Static_assert(
    FK_KIND_COUNT == FK_PATH_CIDS_BLOCKED + 1 &&
        sizeof qxfr_by_kind == FK_KIND_COUNT,
    "qxfr_by_kind needs a verdict for every frame_kind");

/* Error per qxfr_class: prohibited/unknown/truncated -> FRAME_ENCODING_ERROR
 * (draft-ietf-quic-qmux-02 3.2, 4; RFC 9000 12.4); un-negotiated DATAGRAM
 * (RFC 9221 3) and a non-minimal type (RFC 9000 12.4) -> PROTOCOL_VIOLATION. */
static const u8 qxfr_err[] = {
    [QXFR_OK]          = ERR_NO_ERROR,
    [QXFR_FORBIDDEN]   = ERR_FRAME_ENCODING_ERROR,
    [QXFR_UNKNOWN]     = ERR_FRAME_ENCODING_ERROR,
    [QXFR_UNNEG_DGRAM] = ERR_PROTOCOL_VIOLATION,
    [QXFR_NONMINIMAL]  = ERR_PROTOCOL_VIOLATION,
    [QXFR_TRUNC]       = ERR_FRAME_ENCODING_ERROR,
};

/* The QMux frames: QX_TRANSPORT_PARAMETERS (4.2) and both QX_PING (4.3). */
static int qxfr_is_qmux(u64 t) { return t == QXFR_TYPE_TP || qxfr_is_ping(t); }

static qxfr_class qxfr_kind_class(frame_kind k, const qxfr_ext* e) {
  const int on[FK_KIND_COUNT] = {
      [FK_DATAGRAM]        = e->datagram,
      [FK_RESET_STREAM_AT] = e->reset_stream_at,
  };
  return on[k] ? QXFR_OK : (qxfr_class)qxfr_by_kind[k];
}

static qxfr_class qxfr_classify(u64 t, const qxfr_ext* e) {
  return qxfr_is_qmux(t) ? QXFR_OK : qxfr_kind_class(frame_classify(t), e);
}

qxfr_class qxfr_type(
    wired_span rec, usz off, const qxfr_ext* ext, u64* type, usz* type_len) {
  usz o = off;
  if (!varint_take(rec, &o, type)) {
    return QXFR_TRUNC;
  }
  *type_len = o - off;
  if (*type_len != varint_len(*type)) {
    return QXFR_NONMINIMAL;
  }
  return qxfr_classify(*type, ext);
}

u64 qxfr_error(qxfr_class k) {
  if ((usz)k >= sizeof(qxfr_err)) {
    return ERR_FRAME_ENCODING_ERROR;
  }
  return qxfr_err[k];
}
