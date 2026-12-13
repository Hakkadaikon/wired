#include "common/bytes/util/be.h"
#include "tls/handshake/core/tls/alpn.h"
#include "tls/handshake/core/tls/ext_algs.h"
#include "tls/handshake/core/tls/sni.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 9846 4.3: the only EncryptedExtensions this ClientHello can draw:
 * server_name (RFC 6066 3), supported_groups (4.3.7) and ALPN (RFC
 * 7301). */
static const u16 tlsc_ee_types[3] = {SNI_TYPE, EXT_SUPPORTED_GROUPS, ALPN_TYPE};

/* RFC 9846 4.3: types the SDK recognizes that the table there does not
 * list for EncryptedExtensions: signature_algorithms, pre_shared_key,
 * supported_versions, cookie, psk_key_exchange_modes,
 * signature_algorithms_cert, key_share. */
static const u16 tlsc_ee_misplaced[7] = {13, 41, 43, 44, 45, 50, 51};

/* A type outside tlsc_ee_types: illegal_parameter when it belongs in
 * another message, else unsupported_extension (also early_data and the
 * QUIC transport parameters, which 4.3 allows here but this client never
 * offers). */
static u8 tlsc_ee_unoffered_alert(u16 type) {
  if (tlsc_type_in(tlsc_ee_misplaced, 7, type)) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  return TLSC_AL_UNSUPPORTED_EXTENSION;
}

/* The seen-bit of an allowed extension type, 0 when not allowed. */
static u8 tlsc_ee_bit(u16 type) {
  for (usz i = 0; i < 3; i++) {
    if (tlsc_ee_types[i] == type) {
      return (u8)(1u << i);
    }
  }
  return 0;
}

/* RFC 6066 3: the server's server_name reply has empty extension_data. */
static int tlsc_sni_ok(tlsc* c, wired_span data) {
  (void)c;
  return data.n == 0;
}

/* The body check of each extension that has one, and the alert when it
 * fails: a wrong or unoffered ALPN reply is illegal_parameter (RFC 7301
 * 3.2, tlsc_alpn_reply_ok), data after the empty server_name is
 * decode_error (RFC 9846 4.3: trailing data). */
static const struct {
  u16 type;
  int (*ok)(tlsc* c, wired_span data);
  u8 alert;
} tlsc_ee_rows[] = {
    {ALPN_TYPE, tlsc_alpn_reply_ok, TLSC_AL_ILLEGAL_PARAMETER},
    {SNI_TYPE, tlsc_sni_ok, TLSC_AL_DECODE_ERROR},
};

static u8 tlsc_ee_row_alert(tlsc* c, usz i, wired_span data) {
  if (tlsc_ee_rows[i].ok(c, data)) {
    return TLSC_AL_NONE;
  }
  return tlsc_ee_rows[i].alert;
}

static u8 tlsc_ee_data_alert(tlsc* c, u16 type, wired_span data) {
  for (usz i = 0; i < sizeof tlsc_ee_rows / sizeof *tlsc_ee_rows; i++) {
    if (tlsc_ee_rows[i].type == type) {
      return tlsc_ee_row_alert(c, i, data);
    }
  }
  return TLSC_AL_NONE;
}

/* RFC 9846 4.3: offered, and not seen before in this block
 * (illegal_parameter). */
static u8 tlsc_ee_one(tlsc* c, u16 type, wired_span data, u8* seen) {
  u8 bit = tlsc_ee_bit(type);
  if (bit == 0) {
    return tlsc_ee_unoffered_alert(type);
  }
  if ((*seen & bit) != 0) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  *seen |= bit;
  return tlsc_ee_data_alert(c, type, data);
}

/* One extension at p (end bounds the block): 0 to go on, its length in
 * *len; else the alert of a framing error or a refused extension. */
static u8 tlsc_ee_ext(tlsc* c, const u8* p, const u8* end, usz* len, u8* seen) {
  usz dlen;
  if (end - p < 4) {
    return TLSC_AL_DECODE_ERROR;
  }
  dlen = be_get_be16(p + 2);
  *len = 4 + dlen;
  if ((usz)(end - p) < *len) {
    return TLSC_AL_DECODE_ERROR;
  }
  return tlsc_ee_one(c, be_get_be16(p), wired_span_of(p + 4, dlen), seen);
}

static int tlsc_ee_framed(wired_span msg) {
  return msg.n >= 6 && be_get_be16(msg.p + 4) == msg.n - 6;
}

static u8 tlsc_ee_walk(tlsc* c, const u8* p, const u8* end) {
  usz len  = 0;
  u8  seen = 0;
  for (; p < end; p += len) {
    u8 alert = tlsc_ee_ext(c, p, end, &len, &seen);
    if (alert != TLSC_AL_NONE) {
      return alert;
    }
  }
  return TLSC_AL_NONE;
}

/* RFC 9846 4.4.1: EncryptedExtensions; an ALPN reply that was not offered
 * fails, none at all is accepted (D8). The alert of a refusal,
 * 0 to accept. */
static u8 tlsc_ee_alert(tlsc* c, wired_span msg) {
  if (!tlsc_ee_framed(msg)) {
    return TLSC_AL_DECODE_ERROR;
  }
  return tlsc_ee_walk(c, msg.p + 6, msg.p + msg.n);
}

int tlsc_on_ee(tlsc* c, wired_span msg, tlsc_io* io) {
  u8 alert = tlsc_ee_alert(c, msg);
  (void)io;
  if (alert != TLSC_AL_NONE) {
    return tlsc_fail(c, TLSC_ERR, alert);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  c->stage = TLSC_WAIT_CERT;
  return 1;
}
