#include "tls/handshake/core/hrr/hrr_build.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/handshake/core/tls/ext_block.h"
#include "tls/handshake/core/tls/ext_versions.h"
#include "tls/handshake/core/tls/handshake.h"

/* RFC 9846 4.2.3: SHA-256("HelloRetryRequest"). */
const u8 hrr_random[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
                           0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                           0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
                           0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

/* RFC 9846 4.2.3 prefix with the echoed legacy_session_id (sid, 4.1.3),
 * the negotiated cipher_suite (4.2.4: the one the connection will use -- a
 * fixed suite here made a ChaCha20-only client reject the HRR with
 * illegal_parameter), and the HRR random sentinel. Returns the offset past
 * it. */
static usz hrr_prefix(u8* out, usz off, u16 cipher_suite, wired_span sid) {
  be_put_be16(out + off, 0x0303);
  bytes_memcpy(out + off + 2, hrr_random, 32);
  out[off + 34] = (u8)sid.n;
  bytes_memcpy(out + off + 35, sid.p, sid.n);
  off += sid.n;
  be_put_be16(out + off + 35, cipher_suite);
  out[off + 37] = 0; /* compression */
  return off + 38;
}

/* RFC 9846 4.3.1 selected_version 0x0304. */
static int hrr_versions(wired_obuf* out) {
  u8 ext[6];
  be_put_be16(ext, EXT_SUPPORTED_VERSIONS);
  be_put_be16(ext + 2, 2);
  be_put_be16(ext + 4, TLS13_VERSION);
  return tls_ext_append(out, wired_span_of(ext, 6));
}

/* RFC 9846 4.2.4 key_share carries the selected_group only (no key). */
static int hrr_key_share(wired_obuf* out, u16 group) {
  u8 ext[6];
  be_put_be16(ext, EXT_KEY_SHARE);
  be_put_be16(ext + 2, 2);
  be_put_be16(ext + 4, group);
  return tls_ext_append(out, wired_span_of(ext, 6));
}

/* RFC 9846 4.3.2 cookie header: type(2) ext_len(2) cookie_len(2). */
static int hrr_cookie_hdr(wired_obuf* out, usz cl) {
  u8 hdr[6];
  be_put_be16(hdr, EXT_COOKIE);
  be_put_be16(hdr + 2, (u16)(cl + 2));
  be_put_be16(hdr + 4, (u16)cl);
  return bytes_put(
      wired_mspan_of(out->p, out->cap), &out->len, wired_span_of(hdr, 6));
}

static int hrr_cookie_body(wired_obuf* out, wired_span ck) {
  return hrr_cookie_hdr(out, ck.n) && bytes_put(
                                          wired_mspan_of(out->p, out->cap),
                                          &out->len, wired_span_of(ck.p, ck.n));
}

/* RFC 9846 4.3.2 cookie: ext_data is opaque cookie<1..2^16-1>. */
static int hrr_cookie(wired_obuf* out, wired_span ck) {
  if (ck.n == 0) {
    return 1;
  }
  if (ck.n > 0xFFFF) {
    return 0;
  }
  return hrr_cookie_body(out, ck);
}

/* Append all extensions; returns body end offset, or 0 on overflow. */
static usz hrr_exts(wired_obuf* out, u16 group, wired_span ck) {
  int ok = hrr_versions(out);
  ok &= hrr_key_share(out, group);
  ok &= hrr_cookie(out, ck);
  return ok ? out->len : 0;
}

/* Finish the extensions block and patch the handshake length. */
static usz hrr_finish(u8* buf, usz off, usz block_start) {
  usz end;
  if (off == 0) {
    return 0;
  }
  end = tls_ext_block_finish(buf, off, block_start);
  if (end != 0) {
    hs_finish(buf, end);
  }
  return end;
}

/* Header(4) + prefix(38 + sid) + ext block length(2) must fit before
 * extensions; sid is at most 32 bytes (RFC 9846 4.1.2). */
static int hrr_head_fits(usz off, usz cap, wired_span sid) {
  return off != 0 && sid.n <= 32 && off + 40 + sid.n <= cap;
}

int hrr_build(
    u16         cipher_suite,
    u16         selected_group,
    wired_span  sid,
    wired_span  cookie,
    wired_obuf* out) {
  usz        off = hs_begin(out->p, out->cap, HS_SERVER_HELLO);
  usz        block_start, end;
  wired_obuf w;
  if (!hrr_head_fits(off, out->cap, sid)) {
    return 0;
  }
  off         = hrr_prefix(out->p, off, cipher_suite, sid);
  block_start = off;
  w           = obuf_of(out->p, out->cap);
  w.len       = off + 2;
  end = hrr_finish(out->p, hrr_exts(&w, selected_group, cookie), block_start);
  if (end == 0) {
    return 0;
  }
  out->len = end;
  return 1;
}

/* RFC 9846 4.1: msg_type 254, same 4-byte handshake header framing
 * (hs_begin/hs_finish) as every other handshake message, body is
 * the raw hash bytes of ClientHello1. */
#define HS_MESSAGE_HASH 254

/* off (a hs_begin result) plus n more bytes still fits within cap. */
static int hrr_mh_fits(usz off, usz n, usz cap) {
  return off != 0 && off + n <= cap;
}

usz hrr_message_hash(const u8* ch1_hash, usz ch1_hash_len, u8* out, usz cap) {
  usz off = hs_begin(out, cap, HS_MESSAGE_HASH);
  if (!hrr_mh_fits(off, ch1_hash_len, cap)) {
    return 0;
  }
  for (usz i = 0; i < ch1_hash_len; i++) {
    out[off + i] = ch1_hash[i];
  }
  hs_finish(out, off + ch1_hash_len);
  return off + ch1_hash_len;
}
