#include "common/bytes/varint/varint.h"
#include "tls/handshake/core/sdrv/sdrv_tcp_impl.h"

/* RFC 9000 7.4 / 18.2: a malformed, server-only or out-of-range transport
 * parameter (max_udp_payload_size < 1200, ack_delay_exponent > 20,
 * max_ack_delay >= 2^14, active_connection_id_limit < 2) from the client is
 * a TRANSPORT_PARAMETER_ERROR. */
int sdrv_ch_check_client_tp(sdrv* s, const u8* ch_msg, usz ch_len) {
  if (tparam_client_tp_ok(sdrv_tp_seq(ch_msg, ch_len))) {
    return 1;
  }
  s->last_error = ERR_TRANSPORT_PARAMETER_ERROR;
  return 0;
}

/* RFC 9000 7.3: initial_source_connection_id is present and equals the
 * Source CID of the client's Initial -- checked only once the QUIC layer
 * has recorded that SCID (sdrv_set_peer_scid). */
static int sdrv_iscid_ok(const sdrv* s, wired_span tp) {
  wired_span got;
  stp_out    out_v = {0, &got};
  if (!s->peer_scid_set) {
    return 1;
  }
  return stp_parse(tp, TP_INITIAL_SOURCE_CONNECTION_ID, &out_v) &&
         tparam_check_initial_scid(
             got, wired_span_of(s->peer_scid, s->peer_scid_len));
}

/* RFC 9000 7.3: an absent or mismatched initial_source_connection_id MUST
 * be treated as a TRANSPORT_PARAMETER_ERROR. */
int sdrv_ch_check_iscid(sdrv* s, const u8* ch_msg, usz ch_len) {
  if (sdrv_iscid_ok(s, sdrv_tp_seq(ch_msg, ch_len))) {
    return 1;
  }
  s->last_error = ERR_TRANSPORT_PARAMETER_ERROR;
  return 0;
}

/* RFC 9000 7.4.2: without max_paths the parameter is an unknown one. */
static int sdrv_max_path_id_offered(
    const sdrv* s, wired_span tp, wired_span* val) {
  stp_out out = {0, val};
  return s->limits.max_paths != 0 &&
         stp_parse(tp, TP_INITIAL_MAX_PATH_ID, &out);
}

/* Both connection IDs of the client's Initial have a length; also true for a
 * driver that never saw the header. */
static int sdrv_cids_nonempty(const sdrv* s) {
  return !s->peer_scid_set || (s->peer_scid_len != 0 && s->odcid_len != 0);
}

/* val is one whole varint, at most the largest path ID. An empty val decodes
 * as no varint and leaves *v above it. */
static int sdrv_max_path_id_ok(wired_span val, u64* v) {
  *v = ~0ull;
  return varint_decode(val.p, val.n, v) == val.n && *v <= 0xffffffff;
}

static u64 sdrv_max_path_id_error(sdrv* s, wired_span val) {
  if (!sdrv_cids_nonempty(s)) {
    return ERR_PROTOCOL_VIOLATION;
  }
  return sdrv_max_path_id_ok(val, &s->peer_max_path_id)
             ? 0
             : ERR_TRANSPORT_PARAMETER_ERROR;
}

/* RFC 10069 2.1: a client's initial_max_path_id turns multipath on when this
 * server offers it too; a value above 2^32-1 is a TRANSPORT_PARAMETER_ERROR,
 * a zero-length connection ID in the packet a PROTOCOL_VIOLATION. */
int sdrv_ch_check_max_path_id(sdrv* s, const u8* ch_msg, usz ch_len) {
  wired_span val;
  u64        e;
  s->mp_on = 0;
  if (!sdrv_max_path_id_offered(s, sdrv_tp_seq(ch_msg, ch_len), &val)) {
    return 1;
  }
  e        = sdrv_max_path_id_error(s, val);
  s->mp_on = e == 0;
  if (e) {
    s->last_error = e;
  }
  return e == 0;
}
