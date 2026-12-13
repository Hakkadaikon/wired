#include "tls/ext/grease/grease.h"
#include "tls/handshake/core/sdrv/sdrv_tcp_impl.h"

static int sdrv_ch_retry_cipher_ok(sdrv* s);
static int sdrv_ch_negotiate_cipher_gate(sdrv* s, const u8* ch_msg, usz ch_len);
static int sdrv_ch_negotiate_and_keyshare(
    sdrv* s, const u8* ch_msg, usz ch_len);
static u32 sdrv_first_flight_version(const sdrv* s);

/* RFC 9846 4.3.8: no share for the selected group (sdrv_ch_wanted_group)
 * means the client held its share back -- the "need a HelloRetryRequest"
 * condition. Records the negotiated
 * cipher_suite and Hash(ClientHello1) for sdrv_build_hrr/the post-HRR
 * ClientHello2 check, and marks hrr_needed. */
void sdrv_ch_arm_hrr(sdrv* s, const u8* ch_msg, usz ch_len) {
  s->hrr_needed       = 1;
  s->hrr_cipher_suite = s->cipher_suite;
  tls_hash_of(s->cipher_suite)->digest(ch_msg, ch_len, s->ch1_hash);
}

/* RFC 9846 4.2.2: after a HelloRetryRequest, ClientHello2 MUST renegotiate
 * to the same cipher_suite ClientHello1 got (the client is retrying with a
 * key_share, not renegotiating algorithms). Only meaningful when
 * s->hrr_sent; sets s->last_error and returns 0 on a mismatch. */
static int sdrv_ch_retry_cipher_ok(sdrv* s) {
  if (!s->hrr_sent || s->cipher_suite == s->hrr_cipher_suite) {
    return 1;
  }
  s->last_error = err_crypto(47); /* illegal_parameter */
  return 0;
}

/* Cipher suite negotiated and (on the post-HRR ClientHello2) checked against
 * ClientHello1's. Returns 1 to keep processing, 0 on a real rejection. */
static int sdrv_ch_negotiate_cipher_gate(
    sdrv* s, const u8* ch_msg, usz ch_len) {
  usz body;
  if (!sdrv_ch_negotiate(s, ch_msg, ch_len, &body)) {
    return 0;
  }
  return sdrv_ch_retry_cipher_ok(s) && sdrv_tcp_suite_ok(s);
}

/* Cipher suite negotiated (and, on the post-HRR ClientHello2, checked
 * against ClientHello1's); the client's key_share taken, or its
 * absence armed as an HRR instead of an outright rejection. */
static int sdrv_ch_negotiate_and_keyshare(
    sdrv* s, const u8* ch_msg, usz ch_len) {
  if (!sdrv_ch_negotiate_cipher_gate(s, ch_msg, ch_len)) {
    return 0;
  }
  return sdrv_ch_keyshare_or_arm_hrr(s, ch_msg, ch_len);
}

/* legacy_session_id recorded (first, so a HelloRetryRequest echoes it
 * too), negotiated, and key_share taken -- the required-field half of
 * sdrv_recv_client_hello. */
int sdrv_ch_required_fields(sdrv* s, const u8* ch_msg, usz ch_len) {
  if (!sdrv_take_client_sid(s, ch_msg, ch_len)) {
    return 0;
  }
  return sdrv_ch_negotiate_and_keyshare(s, ch_msg, ch_len);
}

/* RFC 9001 8.2: MUST close with missing_extension (RFC 9846 B.2 alert 109)
 * when the ClientHello carries no quic_transport_parameters extension. Sets
 * s->last_error and returns 0 on that rejection, 1 otherwise. */
int sdrv_ch_require_tp_ext(sdrv* s, const u8* ch_msg, usz ch_len) {
  wired_span ext;
  int        found = sdrv_find_client_tp_ext(ch_msg, ch_len, &ext);
  if (encext_required_ok(found)) {
    return 1;
  }
  s->last_error = err_crypto(109);
  return 0;
}

/* The ClientHello's TP TLV sequence (extension_data past its 4-byte header),
 * or an empty span if the extension is absent or its own framing is
 * malformed -- either case is "nothing to check here", left to the
 * individual takers elsewhere to degrade gracefully. */
wired_span sdrv_tp_seq(const u8* ch_msg, usz ch_len) {
  wired_span ext, tp = wired_span_of(0, 0);
  if (!sdrv_find_client_tp_ext(ch_msg, ch_len, &ext)) {
    return tp;
  }
  tpext_decode(ext, &tp);
  return tp;
}

/* RFC 9000 7.4: a transport parameter id MUST NOT appear more than once. A
 * repeat is a TRANSPORT_PARAMETER_ERROR (0x08), checked once the extension
 * itself is confirmed present (sdrv_ch_require_tp_ext) and before any
 * individual parameter is read out of it. */
int sdrv_ch_reject_dup_tp(sdrv* s, const u8* ch_msg, usz ch_len) {
  wired_span tp = sdrv_tp_seq(ch_msg, ch_len);
  if (tp.n == 0 || tparam_no_duplicates(tp)) {
    return 1;
  }
  s->last_error = ERR_TRANSPORT_PARAMETER_ERROR;
  return 0;
}

/* The value bytes of a version_information TP in the ClientHello's TP
 * sequence, if present. Returns 1 and sets *bytes on a match, 0 if the TP
 * sequence is empty or carries no such parameter ("absent", not an error --
 * see sdrv_ch_check_version_information's doc). */
/* The value bytes of transport parameter `id` in the ClientHello's TP
 * sequence: 1 and *bytes set when present, 0 when absent or no sequence. */
static int sdrv_find_tp(
    const u8* ch_msg, usz ch_len, u64 id, wired_span* bytes) {
  wired_span tp    = sdrv_tp_seq(ch_msg, ch_len);
  stp_out    out_v = {0, bytes};
  if (tp.n == 0) {
    return 0;
  }
  return stp_parse(tp, id, &out_v);
}

int sdrv_find_version_information(
    const u8* ch_msg, usz ch_len, wired_span* bytes) {
  return sdrv_find_tp(ch_msg, ch_len, TP_VERSION_INFORMATION, bytes);
}

/* An empty-valued flag TP `id` this server understands: a non-empty value
 * is a TRANSPORT_PARAMETER_ERROR; an empty one sets *flag. Absent is fine. */
static int sdrv_ch_empty_tp_flag(
    sdrv* s, const u8* ch_msg, usz ch_len, u64 id, int* flag) {
  wired_span bytes;
  if (!sdrv_find_tp(ch_msg, ch_len, id, &bytes)) {
    return 1;
  }
  if (bytes.n != 0) {
    s->last_error = ERR_TRANSPORT_PARAMETER_ERROR;
    return 0;
  }
  *flag = 1;
  return 1;
}

/* RFC 9287 3: this server understands grease_quic_bit -- an empty one
 * records that the client accepts packets with the QUIC Bit cleared. */
int sdrv_ch_check_grease_quic_bit(sdrv* s, const u8* ch_msg, usz ch_len) {
  return sdrv_ch_empty_tp_flag(
      s, ch_msg, ch_len, TP_GREASE_QUIC_BIT, &s->peer_grease_quic_bit);
}

/* draft-ietf-quic-reliable-stream-reset-11 3: reset_stream_at (0x1d) is
 * empty-valued; this server understands it (an empty one lets it send
 * RESET_STREAM_AT to the client, srvrun_wt_reset_frames). */
int sdrv_ch_check_reset_stream_at(sdrv* s, const u8* ch_msg, usz ch_len) {
  return sdrv_ch_empty_tp_flag(
      s, ch_msg, ch_len, TP_RESET_STREAM_AT, &s->peer_reset_stream_at);
}

/* RFC 9368 4 x RFC 9846 4.2.2: Chosen is validated against the version the
 * client's FIRST flight used, not the current wire version -- a post-HRR
 * ClientHello2 arrives in the negotiated version but must repeat
 * ClientHello1's version_information verbatim, so its Chosen still names
 * the original version. */
static u32 sdrv_first_flight_version(const sdrv* s) {
  return s->client_version ? s->client_version : VERSION_1;
}

/* RFC 9368 2.2/4: a well-formed version_information arrived -- its Chosen
 * Version must equal the version the client's first flight used
 * (VERSION_NEGOTIATION_ERROR otherwise). The flight stays in that version
 * (negotiated_version 0) unless the application named versions to prefer
 * (sdrv_set_prefer_versions): then the first of those, in this server's
 * order (v2, then v1 -- the client's order is advisory, RFC 9368 3), that
 * the client lists becomes the version the whole server flight replies in.
 * Not upgrading by default keeps a v1-first client able to resume (RFC
 * 9369 5: a ticket is only good in the version that issued it). */
int sdrv_ch_take_version_information(sdrv* s, const version_information* vi) {
  vers_set us;
  u32      pick;
  if (!verinfo_chosen_ok(vi->chosen, sdrv_first_flight_version(s))) {
    s->last_error = EC_VERSION_NEGOTIATION_ERROR;
    return 0;
  }
  vers_init_prefer(&us, s->versions, s->prefer_versions);
  if (verinfo_pick_compatible(vi, verlist_of(us.versions, us.n), &pick)) {
    s->negotiated_version = pick;
  }
  return 1;
}
