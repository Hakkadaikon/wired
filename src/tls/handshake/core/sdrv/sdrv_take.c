#include "tls/handshake/core/sdrv/sdrv_impl.h"

static int sdrv_ch_ext_one(
    const sdrv_ch_block* blk, usz* q, unsigned want_type, wired_span* ext);

/* The message is a well-framed ClientHello; sets *body_len. */
int sdrv_is_client_hello(const u8* buf, usz n, usz* body_len) {
  u8 type;
  return hs_parse(wired_span_of(buf, n), &type, body_len) == 4 &&
         type == HS_CLIENT_HELLO;
}

/* Locate the ClientHello's extensions list within body (a real, already
 * length-validated ClientHello body, per hs_parse): sets *start to just
 * past the 2-byte extensions-length field and *end to where the list
 * actually ends. The extensions-length field is self-reported by the peer,
 * so *end is clamped to body -- a claimed length that would run past the
 * real body is a malformed ClientHello and fails closed (0) here, rather
 * than handing an out-of-bounds *end to the walkers below. */
int sdrv_ch_exts_span(const u8* b, usz body, usz* start, usz* end) {
  usz exts = sdrv_ch_prefix(b, body);
  usz blen;
  if (exts == 0) {
    return 0;
  }
  blen   = (usz)b[exts] << 8 | b[exts + 1];
  *start = exts + 2;
  *end   = *start + blen;
  return *end <= body;
}

/* A well-framed ClientHello message (header included) whose extensions list
 * fits its body: *start and *end bound that list relative to ch + 4. */
int sdrv_ch_exts_of(const u8* ch, usz ch_len, usz* start, usz* end) {
  usz body;
  if (!sdrv_is_client_hello(ch, ch_len, &body)) {
    return 0;
  }
  return sdrv_ch_exts_span(ch + 4, body, start, end);
}

/* Take the client's want_group key_share from a ClientHello (header
 * included). */
static int sdrv_take_client_keyshare(
    const u8* ch, usz ch_len, u16 want_group, u8 pub[65]) {
  usz start, end;
  if (!sdrv_ch_exts_of(ch, ch_len, &start, &end)) {
    return 0;
  }
  return sdrv_ch_walk(ch + 4, start, end, want_group, pub);
}

/* One extension at *q: -1 overrun, 1 if it names want_type (*ext set to its
 * full TLV, header included), 0 skip; *q advances. */
static int sdrv_ch_ext_one(
    const sdrv_ch_block* blk, usz* q, unsigned want_type, wired_span* ext) {
  unsigned type;
  usz      dlen, start = *q;
  if (!sdrv_ch_hdr(blk, q, &type, &dlen)) {
    return -1;
  }
  if (type != want_type) {
    return 0;
  }
  *ext = wired_span_of(blk->b + start, 4 + dlen);
  return 1;
}

/* Walk the same extension list as sdrv_ch_walk for one extension_type,
 * independently of the key_share scan -- a small dedicated walk rather than
 * folding unrelated searches into one function, to keep CCN low. Shared by
 * the quic_transport_parameters (RFC 9001 8.2, 0x39) and pre_shared_key
 * (RFC 9846 4.3.11, 0x0029) lookups below. */
int sdrv_ch_find_ext(
    const u8* b, usz q, usz end, unsigned want_type, wired_span* ext) {
  sdrv_ch_block blk = {b, end};
  int           r   = 0;
  while (r == 0 && q + 4 <= end) {
    r = sdrv_ch_ext_one(&blk, &q, want_type, ext);
  }
  return r == 1;
}

/* Find the ClientHello's quic_transport_parameters extension_data (the raw
 * TLV, header included, as tpext_decode expects). Returns 1 and sets
 * *ext on success, 0 if the ClientHello is malformed or carries no such
 * extension. */
int sdrv_find_client_tp_ext(const u8* ch, usz ch_len, wired_span* ext) {
  return sdrv_find_client_ext(ch, ch_len, TPEXT_TYPE, ext);
}

int sdrv_find_client_psk_ext(const u8* ch, usz ch_len, wired_span* ext) {
  return sdrv_find_client_ext(ch, ch_len, EXT_PRE_SHARED_KEY, ext);
}

/* Locate any extension_type in the ClientHello by its raw code point (the
 * general form of sdrv_find_client_tp_ext/sdrv_find_client_psk_ext above, for
 * guards that check several unrelated extension types). Returns 1 and sets *ext
 * (header included) on success, 0 if the ClientHello is malformed or the
 * type is absent. */
int sdrv_find_client_ext(
    const u8* ch, usz ch_len, unsigned want_type, wired_span* ext) {
  usz start, end;
  if (!sdrv_ch_exts_of(ch, ch_len, &start, &end)) {
    return 0;
  }
  return sdrv_ch_find_ext(ch + 4, start, end, want_type, ext);
}

/* The ClientHello's decoded transport-parameter sequence in *tp; 0 if the
 * extension is missing or malformed. */
static int sdrv_client_tp(const u8* ch, usz ch_len, wired_span* tp) {
  wired_span ext;
  if (!sdrv_find_client_tp_ext(ch, ch_len, &ext)) {
    return 0;
  }
  return tpext_decode(ext, tp) != 0;
}

/* RFC 9000 4.1/18.2 (and RFC 9221 3 for max_datagram_frame_size): extract
 * one integer-valued transport parameter (param_id) from the ClientHello's
 * transport parameters, if present. Leaves *out at 0 (absent) when the
 * extension or the specific parameter is missing -- an optional parameter
 * defaulting to "send nothing" when unadvertised, never a rejection. */
void sdrv_take_peer_tp_int(const u8* ch, usz ch_len, u64 param_id, u64* out) {
  wired_span tp;
  stp_out    out_v = {out, 0};
  *out             = 0;
  if (sdrv_client_tp(ch, ch_len, &tp)) {
    stp_parse(tp, param_id, &out_v);
  }
}

/* RFC 9000 18.2: 1 + the integer transport parameter param_id from the
 * ClientHello, or 0 when it is absent -- for parameters whose absence means
 * a non-zero default (ack_delay_exponent, max_ack_delay), so an explicit 0
 * stays distinguishable. */
u64 sdrv_peer_tp_plus1(const u8* ch, usz ch_len, u64 param_id) {
  wired_span tp;
  u64        v     = 0;
  stp_out    out_v = {&v, 0};
  if (!sdrv_client_tp(ch, ch_len, &tp)) {
    return 0;
  }
  return stp_parse(tp, param_id, &out_v) ? v + 1 : 0;
}

/* The legacy_session_id at body offset 34 is fully framed in ch_msg: the length
 * byte is present, is <=32, and its bytes all lie within ch_msg. */
int sdrv_sid_fits(const u8* ch_msg, usz ch_len) {
  return ch_len >= 4 + 35 && ch_msg[4 + 34] <= 32 &&
         ch_len >= 4 + 35 + (usz)ch_msg[4 + 34];
}

/* RFC 9001 8.4: QUIC runs TLS 1.3 over QUIC framing rather than TLS
 * record framing, so a compliant client's ClientHello always carries an
 * empty legacy_session_id; a non-empty one is a connection error of type
 * PROTOCOL_VIOLATION. Over TCP any 0..32-byte id is fine (RFC 9846 4.1.2
 * middlebox compatibility). Sets s->last_error and returns 0 on that
 * rejection. */
int sdrv_reject_nonempty_sid(sdrv* s, u8 len) {
  if (len == 0 || s->tcp) {
    return 1;
  }
  s->last_error = ERR_PROTOCOL_VIOLATION;
  return 0;
}

/* Fresh P-256 ephemeral pair into server_priv/server_pub. */
static int sdrv_p256_keypair(sdrv* s) {
  return p256_keygen(s->server_priv) &&
         p256_pubkey_encode(s->server_pub, s->server_priv);
}

/* The ephemeral pair drawn; switches the connection's ECDHE group on
 * success. A local failure (RNG) is internal_error (alert 80), not the
 * client's fault. */
static int sdrv_p256_ephemeral(sdrv* s) {
  if (!sdrv_p256_keypair(s)) {
    s->last_error = err_crypto(80);
    return 0;
  }
  s->group = GROUP_SECP256R1;
  return 1;
}

/* The taken share must be a real SEC1 uncompressed on-curve point -- a
 * wrong-length or off-curve secp256r1 share is illegal_parameter
 * (sdrv_ch_share_bad), never an HRR. */
static int sdrv_p256_share_ok(const u8* pub) {
  ec_point p;
  return p256_pubkey_decode(pub, &p);
}

/* RFC 9846 4.3.8.2: take the client's secp256r1 share (kwik offers ONLY
 * P-256) and switch this connection's ECDHE to P-256 with a fresh
 * ephemeral pair; 0 if the share is not a valid SEC1 uncompressed point,
 * or (last_error internal_error) the server's pair cannot be drawn. */
static int sdrv_ch_take_p256(sdrv* s, const u8* ch_msg, usz ch_len) {
  if (!sdrv_take_client_keyshare(
          ch_msg, ch_len, GROUP_SECP256R1, s->client_pub)) {
    return 0;
  }
  return sdrv_p256_share_ok(s->client_pub) && sdrv_p256_ephemeral(s);
}

/* Take the client's x25519 share (32 bytes, RFC 7748); the server's x25519
 * pair is the one sdrv_init installed. */
static int sdrv_ch_take_x25519(sdrv* s, const u8* ch_msg, usz ch_len) {
  return sdrv_take_client_keyshare(ch_msg, ch_len, GROUP_X25519, s->client_pub);
}

/* Share takers, keyed by NamedGroup (RFC 9846 4.3.7). */
static const struct {
  u16          group;
  sdrv_ch_gate take;
} SDRV_GROUP_TAKERS[] = {
    {GROUP_X25519, sdrv_ch_take_x25519},
    {GROUP_SECP256R1, sdrv_ch_take_p256},
};

int sdrv_ch_take_group(sdrv* s, u16 g, const u8* ch_msg, usz ch_len) {
  for (usz i = 0; i < sizeof SDRV_GROUP_TAKERS / sizeof *SDRV_GROUP_TAKERS;
       i++) {
    if (SDRV_GROUP_TAKERS[i].group == g) {
      return SDRV_GROUP_TAKERS[i].take(s, ch_msg, ch_len);
    }
  }
  return 0;
}
