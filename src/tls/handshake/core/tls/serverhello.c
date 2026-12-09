#include "tls/handshake/core/tls/serverhello.h"

#include "tls/handshake/core/tls/ext_versions.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/serverhello_impl.h"

/* Skip the ServerHello prefix (RFC 8446 4.1.3): legacy_version(2) random(32)
 * session_id(1+len) cipher_suite(2) compression(1). Sets *cipher and returns
 * the offset of the extensions length field, or 0 if it overruns. */
static usz sh_prefix(wired_span b, u16* cipher, usz* exts) {
  usz p = 34; /* version + random */
  if (b.n < 35) {
    return 0;
  }
  p += 1 + b.p[34]; /* session_id */
  if (p + 3 > b.n) {
    return 0;
  }
  *cipher = (u16)b.p[p] << 8 | b.p[p + 1];
  *exts   = p + 3; /* past cipher_suite + compression */
  return *exts;
}

/* The extensions length at exts is consistent with body length n; returns the
 * extensions block as a span. */
static int sh_block(wired_span b, usz exts, wired_span* block) {
  usz blen, q, end;
  if (exts + 2 > b.n) {
    return 0;
  }
  blen = (usz)b.p[exts] << 8 | b.p[exts + 1];
  q    = exts + 2;
  end  = q + blen;
  if (end > b.n) {
    return 0;
  }
  *block = wired_span_of(b.p + q, end - q);
  return 1;
}

/* The message is a well-framed ServerHello; sets *body_len. */
static int is_server_hello(wired_span buf, usz* body_len) {
  u8 type;
  return hs_parse(wired_span_of(buf.p, buf.n), &type, body_len) == 4 &&
         type == HS_SERVER_HELLO;
}

/* Locate the extensions block of the ServerHello body b (body_len);
 * legacy_compression_method, just before it, MUST be 0 (RFC 9846 4.2.3). */
static int sh_locate(wired_span b, u16* cipher, wired_span* block) {
  usz exts;
  return sh_prefix(b, cipher, &exts) && b.p[exts - 1] == 0 &&
         sh_block(b, exts, block);
}

/* RFC 8446 4.1.3: ServerHello.legacy_version MUST be 0x0303. */
static int sh_legacy_version_ok(wired_span b) {
  return b.p[0] == 0x03 && b.p[1] == 0x03;
}

/* RFC 8446 4.1.3: the last 8 bytes of random equal "DOWNGRD" || 0x01 (a
 * TLS 1.2 server's downgrade sentinel) or "DOWNGRD" || 0x00 (TLS 1.1 and
 * below). b is the body: random spans [2, 34), its tail starts at 26. */
static int sh_downgrade_sentinel(wired_span b) {
  static const u8 downgrd[7] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44};
  const u8*       r          = b.p + 26;
  for (usz i = 0; i < 7; i++) {
    if (r[i] != downgrd[i]) {
      return 0;
    }
  }
  return r[7] <= 1;
}

/* RFC 8446 4.2.1 / Appendix D.1: the server's selected version MUST be
 * TLS 1.3 (supported_versions present and 0x0304), legacy_version MUST be
 * 0x0303, and the random MUST NOT carry a downgrade sentinel -- anything
 * else is a downgrade a TLS-1.3-only client aborts (protocol_version). */
static int sh_version_ok(wired_span body, u16 version) {
  return version == 0x0304 && sh_legacy_version_ok(body) &&
         !sh_downgrade_sentinel(body);
}

/* Locate the extensions block of body, walk it into *f, then enforce the
 * version/downgrade checks over what was taken. */
static int sh_take(wired_span body, serverhello_out* out, sh_fields* f) {
  wired_span block;
  if (!sh_locate(body, &out->cipher, &block)) {
    return 0;
  }
  return serverhello_walk(block, f) && sh_version_ok(body, out->version);
}

/* Shared body for both entry points: locate the extensions block and walk
 * it into *f (pub/version/pub_cap/x25519_only already set by the caller). */
static int sh_parse(wired_span buf, serverhello_out* out, sh_fields* f) {
  usz body_len;
  f->version        = &out->version;
  f->psk_selected   = &out->psk_selected;
  out->version      = 0; /* absent supported_versions must not read as 1.3 */
  out->psk_selected = 0;
  if (!is_server_hello(buf, &body_len)) {
    return 0;
  }
  return sh_take(wired_span_of(buf.p + 4, body_len), out, f);
}

int tls_parse_server_hello(
    wired_span buf, u8 server_pub[32], serverhello_out* out) {
  sh_fields f = {server_pub, 0, 0, 32, 0, 1, 0};
  return sh_parse(buf, out, &f);
}

int tls_parse_server_hello_group(
    wired_span buf, u8 server_pub[65], u16* group, serverhello_out* out) {
  sh_fields f = {server_pub, 0, 0, 65, 0, 0, 0};
  if (!sh_parse(buf, out, &f)) {
    return 0;
  }
  *group = f.group;
  return 1;
}
