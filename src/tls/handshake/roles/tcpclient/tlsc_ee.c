#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/handshake/core/tls/alpn.h"
#include "tls/handshake/core/tls/ext_algs.h"
#include "tls/handshake/core/tls/sni.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 9846 4.3: the only EncryptedExtensions this ClientHello can draw:
 * server_name (RFC 6066 3), supported_groups (4.3.7) and ALPN (RFC
 * 7301); anything else is unsupported_extension. */
static const u16 tlsc_ee_types[3] = {SNI_TYPE, EXT_SUPPORTED_GROUPS, ALPN_TYPE};

/* The seen-bit of an allowed extension type, 0 when not allowed. */
static u8 tlsc_ee_bit(u16 type) {
  for (usz i = 0; i < 3; i++) {
    if (tlsc_ee_types[i] == type) {
      return (u8)(1u << i);
    }
  }
  return 0;
}

/* RFC 9846 4.3: allowed and not seen before in this block. */
static int tlsc_ee_fresh(u8 bit, u8 seen) {
  return bit != 0 && (seen & bit) == 0;
}

/* RFC 7301 3.1: the server's ALPN reply names exactly one protocol, and
 * it must be the one offered. */
static int tlsc_alpn_ok(wired_span data) {
  static const u8 want[] = {0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  return bytes_span_eq(data, wired_span_of(want, sizeof(want)));
}

/* RFC 6066 3: the server's server_name reply has empty extension_data. */
static int tlsc_sni_ok(wired_span data) { return data.n == 0; }

/* The body check of each extension that has one. */
static const struct {
  u16 type;
  int (*ok)(wired_span data);
} tlsc_ee_rows[] = {{ALPN_TYPE, tlsc_alpn_ok}, {SNI_TYPE, tlsc_sni_ok}};

static int tlsc_ee_data_ok(u16 type, wired_span data) {
  for (usz i = 0; i < sizeof tlsc_ee_rows / sizeof *tlsc_ee_rows; i++) {
    if (tlsc_ee_rows[i].type == type) {
      return tlsc_ee_rows[i].ok(data);
    }
  }
  return 1;
}

static int tlsc_ee_one(u16 type, wired_span data, u8* seen) {
  u8 bit = tlsc_ee_bit(type);
  if (!tlsc_ee_fresh(bit, *seen)) {
    return 0;
  }
  *seen |= bit;
  return tlsc_ee_data_ok(type, data);
}

/* One extension at p (end bounds the block): 1 to go on, its length in
 * *len; 0 on a framing error or a refused extension. */
static int tlsc_ee_ext(const u8* p, const u8* end, usz* len, u8* seen) {
  usz dlen;
  if (end - p < 4) {
    return 0;
  }
  dlen = be_get_be16(p + 2);
  *len = 4 + dlen;
  if ((usz)(end - p) < *len) {
    return 0;
  }
  return tlsc_ee_one(be_get_be16(p), wired_span_of(p + 4, dlen), seen);
}

static int tlsc_ee_framed(wired_span msg) {
  return msg.n >= 6 && be_get_be16(msg.p + 4) == msg.n - 6;
}

static int tlsc_ee_walk(const u8* p, const u8* end) {
  usz len  = 0;
  u8  seen = 0;
  for (; p < end; p += len) {
    if (!tlsc_ee_ext(p, end, &len, &seen)) {
      return 0;
    }
  }
  return 1;
}

/* RFC 9846 4.4.1: EncryptedExtensions; an ALPN reply other than
 * http/1.1 fails, none at all is accepted (D8). */
static int tlsc_ee_ok(wired_span msg) {
  return tlsc_ee_framed(msg) && tlsc_ee_walk(msg.p + 6, msg.p + msg.n);
}

int tlsc_on_ee(tlsc* c, wired_span msg, tlsc_io* io) {
  (void)io;
  if (!tlsc_ee_ok(msg)) {
    return tlsc_fail(c, TLSC_ERR);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  c->stage = TLSC_WAIT_CERT;
  return 1;
}
