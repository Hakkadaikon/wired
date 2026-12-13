#include "transport/qmux/tp/qxtp.h"

#include "common/bytes/varint/varint.h"
#include "common/diag/error/error.h"
#include "tls/ext/tparam/tparam.h"
#include "tls/ext/tparam/tpblob.h"
#include "transport/qmux/rec/qxrec.h"

/* initial_max_streams_* above 2^60 is a TRANSPORT_PARAMETER_ERROR
 * (RFC 9000 4.6). */
#define QXTP_STREAMS_MAX (1ULL << 60)

/* How a received id is handled (draft-ietf-quic-qmux-02 5.1, 5.2, 9). */
enum { QXTP_K_IGNORE = 0, QXTP_K_INT, QXTP_K_FORBID, QXTP_K_RSA };

/* Ids outside RFC 9000 usable with QMux (5.2, 9.1, 9.2); any other is
 * ignored (5.1). */
static const u64 qxtp_ext[] = {
    TP_RESET_STREAM_AT,
    TP_MAX_DATAGRAM_FRAME_SIZE,
    QXTP_ID_MAX_RECORD,
};

/* Index of an id QMux acts on: RFC 9000 18.2 ids 0x00..0x10, then the
 * qxtp_ext rows; QXTP_IX_NONE for any other id. */
#define QXTP_IX_NONE (0x11 + sizeof qxtp_ext / sizeof qxtp_ext[0])
/* Bits of the indexes that duplicate detection covers (RFC 9000 7.4). */
#define QXTP_KNOWN ((1u << QXTP_IX_NONE) - 1)

/* Kind per index: the seven permitted RFC 9000 integers, the rest of
 * 0x00..0x10 prohibited (5.1), then qxtp_ext, then QXTP_IX_NONE. */
static const u8 qxtp_kinds[QXTP_IX_NONE + 1] = {
    QXTP_K_FORBID, QXTP_K_INT,    QXTP_K_FORBID, QXTP_K_FORBID, QXTP_K_INT,
    QXTP_K_INT,    QXTP_K_INT,    QXTP_K_INT,    QXTP_K_INT,    QXTP_K_INT,
    QXTP_K_FORBID, QXTP_K_FORBID, QXTP_K_FORBID, QXTP_K_FORBID, QXTP_K_FORBID,
    QXTP_K_FORBID, QXTP_K_FORBID, QXTP_K_RSA,    QXTP_K_INT,    QXTP_K_INT,
    QXTP_K_IGNORE,
};

static usz qxtp_ext_ix(u64 id) {
  usz i = 0;
  while (i < sizeof qxtp_ext / sizeof qxtp_ext[0] && qxtp_ext[i] != id) {
    i++;
  }
  return i;
}

static usz qxtp_ix(u64 id) {
  return id < 0x11 ? (usz)id : 0x11 + qxtp_ext_ix(id);
}

/* Field for a QXTP_K_INT id. */
static u64* qxtp_slot(qxtp* tp, u64 id) {
  u64* v1[0x0a] = {
      [TP_MAX_IDLE_TIMEOUT] = &tp->max_idle_timeout_ms,
      [TP_INITIAL_MAX_DATA] = &tp->initial_max_data,
      [TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL] =
          &tp->initial_max_stream_data_bidi_local,
      [TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE] =
          &tp->initial_max_stream_data_bidi_remote,
      [TP_INITIAL_MAX_STREAM_DATA_UNI] = &tp->initial_max_stream_data_uni,
      [TP_INITIAL_MAX_STREAMS_BIDI]    = &tp->initial_max_streams_bidi,
      [TP_INITIAL_MAX_STREAMS_UNI]     = &tp->initial_max_streams_uni,
  };
  if (id < 0x0a) {
    return v1[id];
  }
  return id == TP_MAX_DATAGRAM_FRAME_SIZE ? &tp->max_datagram_frame_size
                                          : &tp->max_record_size;
}

typedef int (*qxtp_on)(qxtp* tp, u64 id, wired_span val);

static int qxtp_on_ignore(qxtp* tp, u64 id, wired_span val) {
  (void)tp;
  (void)id;
  (void)val;
  return 1;
}

static int qxtp_on_forbid(qxtp* tp, u64 id, wired_span val) {
  (void)tp;
  (void)id;
  (void)val;
  return 0;
}

/* The value must be exactly one varint (RFC 9000 7.4, 18). */
static int qxtp_on_int(qxtp* tp, u64 id, wired_span val) {
  usz o = 0;
  u64 v = 0;
  if (!varint_take(val, &o, &v) || o != val.n) {
    return 0;
  }
  *qxtp_slot(tp, id) = v;
  return 1;
}

static int qxtp_on_rsa(qxtp* tp, u64 id, wired_span val) {
  (void)id;
  tp->reset_stream_at = val.n == 0;
  return val.n == 0;
}

static const qxtp_on qxtp_ons[] = {
    [QXTP_K_IGNORE] = qxtp_on_ignore,
    [QXTP_K_INT]    = qxtp_on_int,
    [QXTP_K_FORBID] = qxtp_on_forbid,
    [QXTP_K_RSA]    = qxtp_on_rsa,
};

/* One parameter. A repeated id QMux acts on is rejected (RFC 9000 7.4);
 * unknown ids are not tracked, so any number of them is ignored (7.4.2). */
static int qxtp_step(wired_span params, usz* off, qxtp* tp, u32* seen) {
  u64        id  = 0;
  wired_span val = {0};
  usz        r   = tparam_get_blob(
      wired_span_of(params.p + *off, params.n - *off), &id, &val);
  usz ix = qxtp_ix(id);
  if (r == 0 || (*seen & (1u << ix) & QXTP_KNOWN)) {
    return 0;
  }
  *seen |= 1u << ix;
  *off += r;
  return qxtp_ons[qxtp_kinds[ix]](tp, id, val);
}

static int qxtp_walk(wired_span params, qxtp* tp) {
  usz off  = 0;
  u32 seen = 0;
  int ok   = 1;
  while (ok && off < params.n) {
    ok = qxtp_step(params, &off, tp, &seen);
  }
  return ok;
}

int qxtp_valid(const qxtp* tp) {
  return tp->initial_max_streams_bidi <= QXTP_STREAMS_MAX &&
         tp->initial_max_streams_uni <= QXTP_STREAMS_MAX &&
         tp->max_record_size >= QXREC_DEFAULT_SIZE;
}

static int qxtp_ok(wired_span params, qxtp* tp) {
  return qxtp_walk(params, tp) && qxtp_valid(tp);
}

u64 qxtp_take(wired_span params, qxtp* tp) {
  *tp = (qxtp){.max_record_size = QXREC_DEFAULT_SIZE};
  return qxtp_ok(params, tp) ? 0 : ERR_TRANSPORT_PARAMETER_ERROR;
}
