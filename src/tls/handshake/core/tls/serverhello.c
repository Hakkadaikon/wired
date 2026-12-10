#include "tls/handshake/core/tls/serverhello.h"

#include "common/bytes/util/be.h"
#include "tls/handshake/core/tls/ext_versions.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/serverhello_impl.h"

/* Skip the ServerHello prefix (RFC 9846 4.2.3): legacy_version(2) random(32)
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

/* RFC 9846 4.2.3: extensions is the last field, so the block whose length
 * sits at exts ends exactly at the end of the body b. */
static int sh_block_fits(wired_span b, usz exts) {
  return exts + 2 <= b.n && exts + 2 + be_get_be16(b.p + exts) == b.n;
}

/* The extensions block at exts as a span; a length short of or past the
 * body is decode_error (50). */
static int sh_block(
    wired_span b, usz exts, wired_span* block, serverhello_out* out) {
  if (!sh_block_fits(b, exts)) {
    out->alert = 50;
    return 0;
  }
  *block = wired_span_of(b.p + exts + 2, b.n - exts - 2);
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
static int sh_locate(wired_span b, serverhello_out* out, wired_span* block) {
  usz exts;
  return sh_prefix(b, &out->cipher, &exts) && b.p[exts - 1] == 0 &&
         sh_block(b, exts, block, out);
}

/* RFC 9846 4.2.3: ServerHello.legacy_version MUST be 0x0303. */
static int sh_legacy_version_ok(wired_span b) {
  return b.p[0] == 0x03 && b.p[1] == 0x03;
}

/* RFC 9846 4.2.3: the last 8 bytes of random equal "DOWNGRD" || 0x01 (a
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

/* RFC 9846 4.2.3: a legacy_version other than 0x0303 is protocol_version
 * (70). RFC 9846 4.3.1 / 4.2.3: the selected version MUST be TLS 1.3
 * (supported_versions present and 0x0304) and the random MUST NOT carry a
 * downgrade sentinel; either failure keeps illegal_parameter (47). */
static int sh_version_ok(wired_span body, serverhello_out* out) {
  if (!sh_legacy_version_ok(body)) {
    out->alert = 70;
    return 0;
  }
  return out->version == 0x0304 && !sh_downgrade_sentinel(body);
}

/* Locate the extensions block of body, walk it into *f, then enforce the
 * version/downgrade checks over what was taken. */
static int sh_take(wired_span body, serverhello_out* out, sh_fields* f) {
  wired_span block;
  if (!sh_locate(body, out, &block)) {
    return 0;
  }
  return serverhello_walk(block, f) && sh_version_ok(body, out);
}

/* Shared body for both entry points: reset *out, locate the extensions
 * block and walk it into *f (the caller set f's pub, out, pub_cap and
 * x25519_only). */
static int sh_parse(wired_span buf, serverhello_out* out, sh_fields* f) {
  usz body_len;
  out->version      = 0; /* absent supported_versions must not read as 1.3 */
  out->psk_selected = 0;
  out->alert        = 47; /* illegal_parameter unless the walk says more */
  if (!is_server_hello(buf, &body_len)) {
    return 0;
  }
  return sh_take(wired_span_of(buf.p + 4, body_len), out, f);
}

int tls_parse_server_hello(
    wired_span buf, u8 server_pub[32], serverhello_out* out) {
  sh_fields f = {server_pub, out, 0, 32, 0, 1};
  return sh_parse(buf, out, &f);
}

int tls_parse_server_hello_group(
    wired_span buf, u8 server_pub[65], u16* group, serverhello_out* out) {
  sh_fields f = {server_pub, out, 0, 65, 0, 0};
  if (!sh_parse(buf, out, &f)) {
    return 0;
  }
  *group = f.group;
  return 1;
}
