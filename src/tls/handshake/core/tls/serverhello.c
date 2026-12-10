#include "tls/handshake/core/tls/serverhello.h"

#include "common/bytes/util/be.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/serverhello_impl.h"

/* RFC 9846 4.2.3: legacy_session_id_echo<0..32>; b holds its length byte. */
static int sh_sid_ok(wired_span b) { return b.n >= 35 && b.p[34] <= 32; }

/* Skip the ServerHello prefix (RFC 9846 4.2.3): legacy_version(2) random(32)
 * session_id(1+len) cipher_suite(2) compression(1). Sets *cipher and returns
 * the offset of the extensions length field, or 0 if it overruns. */
static usz sh_prefix(wired_span b, u16* cipher, usz* exts) {
  usz p = 34; /* version + random */
  if (!sh_sid_ok(b)) {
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
 * sits at exts ends exactly at the end of the body b. A body that ends at
 * exts has no block at all (a TLS 1.2 ServerHello may be so). */
static int sh_block_fits(wired_span b, usz exts) {
  return exts == b.n ||
         (exts + 2 <= b.n && exts + 2 + be_get_be16(b.p + exts) == b.n);
}

static wired_span sh_block_span(wired_span b, usz exts) {
  if (exts == b.n) {
    return wired_span_of(b.p + exts, 0);
  }
  return wired_span_of(b.p + exts + 2, b.n - exts - 2);
}

/* The extensions block at exts as a span; a length short of or past the
 * body is decode_error (50). */
static int sh_block(
    wired_span b, usz exts, wired_span* block, serverhello_out* out) {
  if (!sh_block_fits(b, exts)) {
    out->alert = 50;
    return 0;
  }
  *block = sh_block_span(b, exts);
  return 1;
}

/* RFC 9846 6: a message whose framing does not parse is decode_error (50);
 * 6.2: any other message where the ServerHello belongs is
 * unexpected_message (10). Sets *body_len. */
static int sh_message(wired_span buf, usz* body_len, serverhello_out* out) {
  u8 type;
  if (hs_parse(buf, &type, body_len) != 4) {
    out->alert = 50;
    return 0;
  }
  out->alert = 10;
  return type == HS_SERVER_HELLO;
}

/* Locate the extensions block of the ServerHello body b at *exts; a prefix
 * that overruns the body is decode_error (50, RFC 9846 6). */
static int sh_locate(
    wired_span b, serverhello_out* out, usz* exts, wired_span* block) {
  if (!sh_prefix(b, &out->cipher, exts)) {
    out->alert = 50;
    return 0;
  }
  return sh_block(b, *exts, block, out);
}

/* RFC 9846 4.2.3: legacy_compression_method, the byte before the extensions
 * length at exts, MUST be 0 (illegal_parameter). */
static int sh_compression_ok(wired_span b, usz exts, serverhello_out* out) {
  out->alert = 47;
  return b.p[exts - 1] == 0;
}

/* RFC 9846 4.3.1: the version is settled before the rest of the ServerHello
 * is looked at. */
static int sh_checked(
    wired_span body, usz exts, wired_span block, serverhello_out* out) {
  return serverhello_version(body, block, out) &&
         sh_compression_ok(body, exts, out);
}

/* Locate the extensions block of body, settle the version, then walk the
 * block into *f. */
static int sh_take(wired_span body, serverhello_out* out, sh_fields* f) {
  wired_span block;
  usz        exts;
  return sh_locate(body, out, &exts, &block) &&
         sh_checked(body, exts, block, out) && serverhello_walk(block, f);
}

/* Shared body for both entry points: reset *out, then parse into *f (the
 * caller set f's pub, out, pub_cap and x25519_only). Every refusal sets its
 * own out->alert. */
static int sh_parse(wired_span buf, serverhello_out* out, sh_fields* f) {
  usz body_len;
  out->version      = 0; /* absent supported_versions must not read as 1.3 */
  out->psk_selected = 0;
  if (!sh_message(buf, &body_len, out)) {
    return 0;
  }
  return sh_take(wired_span_of(buf.p + 4, body_len), out, f);
}

int tls_parse_server_hello(
    wired_span buf, u8 server_pub[32], serverhello_out* out) {
  sh_fields f = {
      .pub = server_pub, .out = out, .pub_cap = 32, .x25519_only = 1};
  return sh_parse(buf, out, &f);
}

int tls_parse_server_hello_group(
    wired_span buf, u8 server_pub[65], u16* group, serverhello_out* out) {
  sh_fields f = {
      .pub = server_pub, .out = out, .pub_cap = 65, .x25519_only = 0};
  if (!sh_parse(buf, out, &f)) {
    return 0;
  }
  *group = f.group;
  return 1;
}
