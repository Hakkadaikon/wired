#include "tls/ext/stp/server_tp.h"

#include "tls/ext/grease/grease.h"
#include "tls/ext/tparam/tparam.h"
#include "tls/ext/tparam/tpblob.h"

/* RFC 9000 18.2 integer-valued parameters the server advertises. Every
 * value comes from a STP_DEFAULT_* macro (server_tp.h), each
 * overridable per build with a -D flag; the buffer-backing invariant on the
 * two stream-data windows (they must equal WIRED_SRVLOOP_WT_BUF_CAP, and
 * why) is documented on STP_DEFAULT_STREAM_DATA_LOCAL and pinned by
 * server_tp_test.c. */
static const struct {
  u64 id, val;
} int_params[] = {
    {TP_MAX_ACK_DELAY, STP_DEFAULT_MAX_ACK_DELAY_MS},
    {TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, STP_DEFAULT_STREAM_DATA_LOCAL},
    {TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, STP_DEFAULT_STREAM_DATA_REMOTE},
    {TP_INITIAL_MAX_STREAM_DATA_UNI, STP_DEFAULT_STREAM_DATA_LOCAL},
    {TP_ACTIVE_CONNECTION_ID_LIMIT, STP_DEFAULT_ACTIVE_CID_LIMIT},
};

/* Append one integer TP at out->len. Returns 1 on success, 0 if it did not
 * fit. */
static int put_int(wired_obuf* out, u64 id, u64 val) {
  usz        before = out->len;
  wired_obuf tail   = obuf_of(out->p + before, out->cap - before);
  usz        w      = tparam_put_int(&tail, id, val);
  out->len += w;
  return w != 0;
}

/* Append one opaque TP (the two connection ids) at out->len. */
static int put_blob(wired_obuf* out, u64 id, wired_span val) {
  usz        before = out->len;
  wired_obuf tail   = obuf_of(out->p + before, out->cap - before);
  usz        w      = tparam_put_blob(&tail, id, val);
  out->len += w;
  return w != 0;
}

/* Append all integer-valued parameters. Returns 1 if every one fit. */
static int put_int_params(wired_obuf* out) {
  int ok = 1;
  for (usz i = 0; i < sizeof(int_params) / sizeof(int_params[0]); i++) {
    ok &= put_int(out, int_params[i].id, int_params[i].val);
  }
  return ok;
}

/* A zero field keeps the built-in default. */
static u64 lim_or(u64 v, u64 dflt) { return v ? v : dflt; }

u64 stp_idle_timeout_ms(const stp_limits* lim) {
  return lim_or(lim ? lim->max_idle_timeout : 0, STP_DEFAULT_IDLE_TIMEOUT_MS);
}

void stp_remembered(const stp_limits* lim, u64 out[STP_REMEMBERED_N]) {
  stp_limits d = {0};
  if (!lim) {
    lim = &d;
  }
  out[0] = lim_or(lim->max_data, STP_DEFAULT_MAX_DATA);
  out[1] = STP_DEFAULT_STREAM_DATA_LOCAL;
  out[2] = STP_DEFAULT_STREAM_DATA_REMOTE;
  out[3] = STP_DEFAULT_STREAM_DATA_LOCAL;
  out[4] = lim_or(lim->max_streams_bidi, STP_DEFAULT_MAX_STREAMS_BIDI);
  out[5] = lim_or(lim->max_streams_uni, STP_DEFAULT_MAX_STREAMS_UNI);
  out[STP_REMEMBERED_DGRAM] = lim->max_datagram_frame_size;
}

/* Append an integer TP only when val is non-zero (RFC 9221 3: 0 or absent
 * both mean "not supported", so omitting it is equivalent and cheaper). No
 * built-in default: unlike max_data/max_streams_bidi, absence is the correct
 * out-of-the-box behavior until a caller opts in. Returns 1 if it fit or was
 * skipped, 0 only on an actual encode failure. */
static int put_int_opt(wired_obuf* out, u64 id, u64 val) {
  return val ? put_int(out, id, val) : 1;
}

/* RFC 10069 2.1: unlike put_int_opt's parameters, 0 is a value of its own --
 * multipath on, with path 0 only -- so max_paths 0 is what omits it. */
static int put_max_path_id(wired_obuf* out, u32 max_paths) {
  return max_paths ? put_int(out, TP_INITIAL_MAX_PATH_ID, max_paths - 1) : 1;
}

/* Append the operator-tunable limits (RFC 9000 18.2) plus the opt-in
 * max_datagram_frame_size (RFC 9221 3) and initial_max_path_id. */
static int put_tunables(wired_obuf* out, const stp_limits* lim) {
  stp_limits d = {0};
  if (!lim) {
    lim = &d;
  }
  return put_int(out, TP_MAX_IDLE_TIMEOUT, stp_idle_timeout_ms(lim)) &
         put_int(
             out, TP_INITIAL_MAX_DATA,
             lim_or(lim->max_data, STP_DEFAULT_MAX_DATA)) &
         put_int(
             out, TP_INITIAL_MAX_STREAMS_BIDI,
             lim_or(lim->max_streams_bidi, STP_DEFAULT_MAX_STREAMS_BIDI)) &
         put_int(
             out, TP_INITIAL_MAX_STREAMS_UNI,
             lim_or(lim->max_streams_uni, STP_DEFAULT_MAX_STREAMS_UNI)) &
         put_int_opt(
             out, TP_MAX_DATAGRAM_FRAME_SIZE, lim->max_datagram_frame_size) &
         put_max_path_id(out, lim->max_paths);
}

/* reset_stream_at (draft-ietf-quic-reliable-stream-reset-11 3): advertise
 * support unconditionally via an empty-valued TP -- the codec
 * (reset_stream_at_encode/_decode) is stable, and announcing costs
 * nothing even though no live sender uses it yet (unlike
 * max_datagram_frame_size, whose receive side is not wired). */
static int put_reset_stream_at(wired_obuf* out) {
  return put_blob(out, TP_RESET_STREAM_AT, wired_span_of(0, 0));
}

/* retry_source_connection_id only when a Retry actually happened -- an
 * unexpected one is a TRANSPORT_PARAMETER_ERROR at the peer (RFC 9000 7.3).
 */
static int put_rscid(wired_obuf* out, wired_span rscid) {
  if (rscid.n == 0) {
    return 1;
  }
  return put_blob(out, TP_RETRY_SOURCE_CONNECTION_ID, rscid);
}

/* stateless_reset_token (RFC 9000 10.3.1/18.2) only when the caller supplied
 * one; the value is exactly 16 bytes by definition, so any other non-zero
 * length is a caller bug and fails the build rather than emitting a TP the
 * peer must reject. */
static int put_sreset_token(wired_obuf* out, wired_span token) {
  if (token.n == 0) {
    return 1;
  }
  return token.n == 16 && put_blob(out, TP_STATELESS_RESET_TOKEN, token);
}

static int lim_no_grease(const stp_limits* lim) {
  return lim && lim->no_grease_quic_bit;
}

/* RFC 9287 3: grease_quic_bit with an empty value -- this server accepts
 * packets with the QUIC Bit cleared (no receive path tests it) -- unless lim
 * says a receive path does (RFC 9443 3). */
static int put_grease_quic_bit(wired_obuf* out, const stp_limits* lim) {
  usz n;
  if (lim_no_grease(lim)) {
    return 1;
  }
  n = grease_encode(out->p + out->len, out->cap - out->len);
  out->len += n;
  return n != 0;
}

int stp_build_server_ret(
    wired_span        original_dcid,
    wired_span        initial_scid,
    wired_span        rscid,
    wired_span        sreset_token,
    const stp_limits* lim,
    wired_obuf*       out) {
  int ok;
  out->len = 0;
  ok = put_blob(out, TP_ORIGINAL_DESTINATION_CONNECTION_ID, original_dcid) &
       put_int_params(out) & put_tunables(out, lim) & put_reset_stream_at(out) &
       put_rscid(out, rscid) & put_sreset_token(out, sreset_token) &
       put_blob(out, TP_INITIAL_SOURCE_CONNECTION_ID, initial_scid) &
       put_grease_quic_bit(out, lim);
  return ok;
}
