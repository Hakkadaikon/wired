#include "test.h"

/* Build a minimal ServerHello (RFC 9846 4.2.3) carrying supported_versions and
 * a single x25519 key_share entry. Returns total message length. */
static usz build_sh(u8* out, usz cap, const u8 pub[32]) {
  usz off = hs_begin(out, cap, 2);
  usz block, end;
  out[off]     = 0x03;
  out[off + 1] = 0x03; /* legacy_version */
  for (usz i = 0; i < 32; i++) {
    out[off + 2 + i] = (u8)(0x10 + i); /* random */
  }
  out[off + 34] = 0; /* session_id len */
  out[off + 35] = 0x13;
  out[off + 36] = 0x01; /* cipher_suite */
  out[off + 37] = 0;    /* compression */
  block         = off + 38;
  off           = block + 2;
  /* supported_versions: type 002b, len 2, TLS 1.3 */
  out[off]     = 0x00;
  out[off + 1] = 0x2b;
  out[off + 2] = 0x00;
  out[off + 3] = 2;
  out[off + 4] = 0x03;
  out[off + 5] = 0x04;
  off += 6;
  /* key_share: type 0033, len 36, group 001d, ke_len 32, key */
  out[off]     = 0x00;
  out[off + 1] = 0x33;
  out[off + 2] = 0x00;
  out[off + 3] = 36;
  out[off + 4] = 0x00;
  out[off + 5] = 0x1d;
  out[off + 6] = 0x00;
  out[off + 7] = 32;
  for (usz i = 0; i < 32; i++) {
    out[off + 8 + i] = pub[i];
  }
  off += 40;
  out[block]     = (u8)((off - block - 2) >> 8);
  out[block + 1] = (u8)(off - block - 2);
  hs_finish(out, off);
  (void)cap;
  (void)end;
  return off;
}

static void test_server_hello_roundtrip(void) {
  u8              pub[32], got[32], buf[256];
  serverhello_out sh = {0};
  for (usz i = 0; i < 32; i++) {
    pub[i] = (u8)(0x80 + i);
  }
  usz w = build_sh(buf, sizeof(buf), pub);
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 1);
  CHECK(sh.cipher == 0x1301);
  CHECK(sh.version == 0x0304);
  for (usz i = 0; i < 32; i++) {
    CHECK(got[i] == pub[i]);
  }
}

static void test_server_hello_wrong_type(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[0]            = 1; /* claim ClientHello */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 10); /* unexpected_message */
}

static void test_server_hello_truncated(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  CHECK(tls_parse_server_hello(wired_span_of(buf, w - 10), got, &sh) == 0);
  CHECK(sh.alert == 50); /* decode_error */
}

/* RFC 9846 4.2.3/4.3.1 (Appendix E.1): a ServerHello without a
 * supported_versions extension is a pre-1.3 negotiation this TLS-1.3-only
 * client MUST reject. Retyping the extension as a 2-byte pre_shared_key
 * keeps the block well-formed, so no selected version is ever taken. */
static void test_server_hello_rejects_missing_supported_versions(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[44]           = 0x00; /* supported_versions type -> pre_shared_key */
  buf[45]           = 0x29;
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 70); /* protocol_version */
}

/* RFC 9846 4.3.1: a selected version other than 0x0304 MUST be rejected
 * (illegal_parameter, 47). */
static void test_server_hello_rejects_non_tls13_version(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[49]           = 0x03; /* selected version 0x0303 */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 47);
}

/* RFC 9846 4.2.3: ServerHello.legacy_version MUST be 0x0303. */
static void test_server_hello_rejects_bad_legacy_version(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[5]            = 0x02; /* legacy_version 0x0302 */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 70); /* protocol_version */
}

/* RFC 9846 4.2.3: the last 8 bytes of random carrying the downgrade
 * sentinel ("DOWNGRD" || 0x01 for TLS 1.2, || 0x00 below) MUST abort. */
static void test_server_hello_rejects_downgrade_sentinel(void) {
  static const u8 sentinel[8] = {0x44, 0x4f, 0x57, 0x4e,
                                 0x47, 0x52, 0x44, 0x01};
  u8              pub[32]     = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  for (usz i = 0; i < 8; i++) {
    buf[6 + 24 + i] = sentinel[i];
  }
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 47);  /* illegal_parameter, with 0x0304 selected */
  buf[6 + 24 + 7] = 0x00; /* TLS 1.1-and-below sentinel */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 47);
  buf[6 + 24 + 7] = 0x02; /* not a sentinel: parse succeeds again */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 1);
}

/* The ServerHello build_sh made in buf, re-framed to a body of k bytes;
 * *alert receives the code of a refusal. */
static int sh_parse_cut_alert(u8* buf, usz k, u8* alert) {
  u8              got[32];
  serverhello_out sh = {0};
  int             r;
  hs_finish(buf, 4 + k);
  r      = tls_parse_server_hello(wired_span_of(buf, 4 + k), got, &sh);
  *alert = sh.alert;
  return r;
}

static int sh_parse_cut(u8* buf, usz k) {
  u8 alert;
  return sh_parse_cut_alert(buf, k, &alert);
}

/* The alert a refused ServerHello of body length k reports (0xff if it was
 * accepted). */
static u8 sh_cut_alert(u8* buf, usz k) {
  u8 alert;
  return sh_parse_cut_alert(buf, k, &alert) ? 0xff : alert;
}

/* RFC 9846 4.2.3: a body ending inside random/session_id, inside
 * cipher_suite+compression, before the extensions length, or shorter than
 * that length claims is malformed; so is an extension overrunning the
 * block or a key_share naming an unknown group (4.2.8). */
static void test_server_hello_malformed_framing(void) {
  /* a body ending right after legacy_compression_method (38) has no
   * supported_versions: protocol_version, not a framing error; one byte
   * more (39) is half an extensions length */
  static const usz cuts[]   = {34, 36, 38, 39, 40};
  static const u8  alerts[] = {50, 50, 70, 50, 50};
  u8               pub[32]  = {0}, buf[256];
  usz              w;
  for (usz i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
    build_sh(buf, sizeof(buf), pub);
    CHECK(sh_cut_alert(buf, cuts[i]) == alerts[i]);
  }
  w = build_sh(buf, sizeof(buf), pub);
  CHECK(sh_parse_cut(buf, w - 4) == 1);
  buf[4 + 40 + 3] = 0xff; /* supported_versions length overruns */
  CHECK(sh_cut_alert(buf, w - 4) == 50);
  build_sh(buf, sizeof(buf), pub);
  buf[4 + 46 + 5] = 0x99; /* key_share group 0x0099: unknown */
  CHECK(sh_parse_cut(buf, w - 4) == 0);
}

/* Append k bytes after the last extension of the build_sh message of
 * length w in buf, growing the extensions length and the handshake length;
 * returns the parse result into *sh. */
static int sh_parse_appended(
    u8* buf, usz w, wired_span x, serverhello_out* sh) {
  u8  got[32];
  usz blen = ((usz)buf[42] << 8 | buf[43]) + x.n;
  bytes_memcpy(buf + w, x.p, x.n);
  buf[42] = (u8)(blen >> 8);
  buf[43] = (u8)blen;
  hs_finish(buf, w + x.n);
  return tls_parse_server_hello(wired_span_of(buf, w + x.n), got, sh);
}

/* RFC 9846 4.2.3: legacy_compression_method MUST be 0. */
static void test_serverhello_compression_nonzero(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[4 + 37]       = 1;
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 47); /* illegal_parameter */
}

/* RFC 9846 4.3: an extension the client never offered is refused. */
static void test_serverhello_unknown_ext(void) {
  static const u8 unknown[4] = {0xff, 0x01, 0x00, 0x00};
  u8              pub[32]    = {0}, buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  CHECK(sh_parse_appended(buf, w, wired_span_of(unknown, 4), &sh) == 0);
  CHECK(sh.alert == 110); /* unsupported_extension */
}

/* RFC 9846 4.3.11: a ServerHello pre_shared_key is selected_identity (2
 * bytes); it is recorded for the caller, and trailing data is refused
 * (4.3). */
static void test_serverhello_psk_recorded(void) {
  static const u8 psk[6]  = {0x00, 0x29, 0x00, 0x02, 0x00, 0x00};
  static const u8 psk3[7] = {0x00, 0x29, 0x00, 0x03, 0x00, 0x00, 0x00};
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh      = {0};
  usz             w       = build_sh(buf, sizeof(buf), pub);
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 1);
  CHECK(sh.psk_selected == 0);
  CHECK(sh_parse_appended(buf, w, wired_span_of(psk, 6), &sh) == 1);
  CHECK(sh.psk_selected == 1);
  w = build_sh(buf, sizeof(buf), pub);
  CHECK(sh_parse_appended(buf, w, wired_span_of(psk3, 7), &sh) == 0);
  CHECK(sh.alert == 50); /* decode_error */
}

/* RFC 9846 4.3: an extensions block whose length runs 2 bytes past the last
 * extension carries trailing data. */
static void test_serverhello_ext_block_tail(void) {
  static const u8 tail[2] = {0, 0};
  u8              pub[32] = {0}, buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  CHECK(sh_parse_appended(buf, w, wired_span_of(tail, 2), &sh) == 0);
  CHECK(sh.alert == 50);
}

/* RFC 9846 4.2.3: the extensions block is the last ServerHello field, so
 * bytes after it inside the message, or a block length past the message,
 * are decode_error. */
static void test_serverhello_body_tail(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[w]            = 0;
  hs_finish(buf, w + 1);
  CHECK(tls_parse_server_hello(wired_span_of(buf, w + 1), got, &sh) == 0);
  CHECK(sh.alert == 50);
  w = build_sh(buf, sizeof(buf), pub);
  buf[43]++; /* extensions length one past the message */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 50);
}

/* RFC 9846 4.3: one byte past the KeyShareEntry inside key_share (the last
 * extension, length at buf[52..53]) is trailing data, decode_error; an
 * unknown group stays illegal_parameter. */
static void test_serverhello_key_share_trailing(void) {
  static const u8 one[1]  = {0};
  u8              pub[32] = {0}, buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[53] += 1;
  CHECK(sh_parse_appended(buf, w, wired_span_of(one, 1), &sh) == 0);
  CHECK(sh.alert == 50);
  w               = build_sh(buf, sizeof(buf), pub);
  buf[4 + 46 + 5] = 0x99; /* key_share group 0x0099: unknown */
  CHECK(sh_parse_appended(buf, w, wired_span_of(one, 0), &sh) == 0);
  CHECK(sh.alert == 47);
}

/* RFC 9846 4.3.1: a ServerHello supported_versions is selected_version (2
 * bytes); 3 bytes is rejected (decode_error). The original extension is
 * retyped to a pre_shared_key so the 3-byte one is the only version. */
static void test_serverhello_versions_len(void) {
  static const u8 sv3[7]  = {0x00, 0x2b, 0x00, 0x03, 0x03, 0x04, 0x00};
  static const u8 sv0[4]  = {0x00, 0x2b, 0x00, 0x00};
  u8              pub[32] = {0}, buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[45]           = 0x29;
  CHECK(sh_parse_appended(buf, w, wired_span_of(sv3, 7), &sh) == 0);
  CHECK(sh.alert == 50);
  w       = build_sh(buf, sizeof(buf), pub);
  buf[45] = 0x29;
  CHECK(sh_parse_appended(buf, w, wired_span_of(sv0, 4), &sh) == 0);
  CHECK(sh.alert == 50); /* a zero-length one */
}

/* RFC 9846 4.3: there MUST NOT be more than one extension of the same type
 * in a given extension block (illegal_parameter). */
static void test_serverhello_dup_ext(void) {
  static const u8 sv[6]   = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
  static const u8 psk2[]  = {0x00, 0x29, 0x00, 0x02, 0x00, 0x00,
                             0x00, 0x29, 0x00, 0x02, 0x00, 0x00};
  u8              pub[32] = {0}, buf[256], ks[40];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  CHECK(sh_parse_appended(buf, w, wired_span_of(sv, 6), &sh) == 0);
  CHECK(sh.alert == 47);
  w = build_sh(buf, sizeof(buf), pub);
  bytes_memcpy(ks, buf + 50, 40);
  CHECK(sh_parse_appended(buf, w, wired_span_of(ks, 40), &sh) == 0);
  CHECK(sh.alert == 47);
  w = build_sh(buf, sizeof(buf), pub);
  CHECK(sh_parse_appended(buf, w, wired_span_of(psk2, 12), &sh) == 0);
  CHECK(sh.alert == 47);
}

/* RFC 9846 4.3: an extension the client recognizes but that is not
 * specified for the ServerHello is illegal_parameter (47); one it does not
 * recognize stays unsupported_extension (110). */
static void test_serverhello_misplaced_ext(void) {
  static const u8 types[] = {0, 10, 13, 16, 42, 44, 45, 50, 57};
  static const u8 reneg[] = {0xff, 0x01, 0x00, 0x00};
  u8              pub[32] = {0}, buf[256], x[4] = {0};
  serverhello_out sh;
  usz             w;
  for (usz i = 0; i < sizeof(types); i++) {
    w    = build_sh(buf, sizeof(buf), pub);
    x[1] = types[i];
    CHECK(sh_parse_appended(buf, w, wired_span_of(x, 4), &sh) == 0);
    CHECK(sh.alert == 47);
  }
  w = build_sh(buf, sizeof(buf), pub);
  CHECK(sh_parse_appended(buf, w, wired_span_of(reneg, 4), &sh) == 0);
  CHECK(sh.alert == 110);
}

/* Grow the legacy_session_id_echo of the build_sh message (length w) in buf
 * to sid zero bytes; returns the new message length. */
static usz sh_with_sid(u8* buf, usz w, u8 sid) {
  for (usz i = w; i > 39; i--) {
    buf[i - 1 + sid] = buf[i - 1];
  }
  for (usz i = 0; i < sid; i++) {
    buf[39 + i] = 0;
  }
  buf[38] = sid;
  hs_finish(buf, w + sid);
  return w + sid;
}

/* RFC 9846 6: a message that cannot be parsed is decode_error (50): a
 * handshake length past the buffer, a body too short for the fixed prefix,
 * legacy_session_id_echo<0..32> longer than 32 (4.2.3), an extensions
 * length past the body. */
static void test_serverhello_framing_is_decode_error(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[3]++; /* handshake length one past the buffer */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 50);
  build_sh(buf, sizeof(buf), pub);
  CHECK(sh_cut_alert(buf, 34) == 50);
  w = sh_with_sid(buf, build_sh(buf, sizeof(buf), pub), 32);
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 1);
  w = sh_with_sid(buf, build_sh(buf, sizeof(buf), pub), 33);
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 50);
  w       = build_sh(buf, sizeof(buf), pub);
  buf[38] = 0xff;
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 50);
  w = build_sh(buf, sizeof(buf), pub);
  buf[43]++;
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 50);
}

/* The build_sh message in buf with its extensions block replaced by the n
 * bytes at buf[from]; returns the alert of the refusal. */
static u8 sh_block_alert(u8* buf, usz from, usz n) {
  for (usz i = 0; i < n; i++) {
    buf[44 + i] = buf[from + i];
  }
  buf[42] = 0;
  buf[43] = (u8)n;
  return sh_cut_alert(buf, 40 + n);
}

/* RFC 9846 4.3.1 / E.1: a ServerHello without supported_versions selects
 * TLS 1.2 or below, which this client does not support: protocol_version
 * (70), whatever else the block holds. 4.2.3: with the downgrade sentinel
 * in random it is illegal_parameter (47). */
static void test_serverhello_no_versions(void) {
  static const u8 reneg[5] = {0xff, 0x01, 0x00, 0x01, 0x00};
  u8              pub[32]  = {0}, buf[256];
  build_sh(buf, sizeof(buf), pub);
  CHECK(sh_cut_alert(buf, 38) == 70); /* no extensions block at all */
  bytes_memcpy(buf + 30, "DOWNGRD\x01", 8);
  CHECK(sh_cut_alert(buf, 38) == 47);
  buf[37] = 0;
  CHECK(sh_cut_alert(buf, 38) == 47);
  build_sh(buf, sizeof(buf), pub);
  CHECK(sh_block_alert(buf, 50, 40) == 70); /* key_share only */
  build_sh(buf, sizeof(buf), pub);
  bytes_memcpy(buf + 100, reneg, 5);
  CHECK(sh_block_alert(buf, 100, 5) == 70); /* not 110 */
}

/* RFC 9846 6.2: a TLS 1.3 ServerHello without key_share is
 * missing_extension (109). */
static void test_serverhello_no_key_share(void) {
  u8 pub[32] = {0}, buf[256];
  build_sh(buf, sizeof(buf), pub);
  CHECK(sh_block_alert(buf, 44, 6) == 109); /* supported_versions only */
}

/* RFC 9846 6.2: another handshake message where the ServerHello belongs is
 * unexpected_message (10). */
static void test_serverhello_wrong_type_alert(void) {
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[0]            = 8; /* EncryptedExtensions */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 10);
}

/* RFC 9846 4.3.1: the version checks come before the rest of the
 * ServerHello, so a bad legacy_version outranks an unknown extension (70,
 * not 110); a selected_version other than 0x0304 is illegal_parameter.
 * legacy_compression_method comes before the extension walk (47, not
 * 110). */
static void test_serverhello_alert_precedence(void) {
  static const u8 reneg[] = {0xff, 0x01, 0x00, 0x00};
  u8              pub[32] = {0}, got[32], buf[256];
  serverhello_out sh;
  usz             w = build_sh(buf, sizeof(buf), pub);
  buf[5]            = 0x02;
  CHECK(sh_parse_appended(buf, w, wired_span_of(reneg, 4), &sh) == 0);
  CHECK(sh.alert == 70);
  w       = build_sh(buf, sizeof(buf), pub);
  buf[49] = 0x03; /* selected_version 0x0303 */
  CHECK(tls_parse_server_hello(wired_span_of(buf, w), got, &sh) == 0);
  CHECK(sh.alert == 47);
  w           = build_sh(buf, sizeof(buf), pub);
  buf[4 + 37] = 1; /* legacy_compression_method, and an unknown extension */
  CHECK(sh_parse_appended(buf, w, wired_span_of(reneg, 4), &sh) == 0);
  CHECK(sh.alert == 47);
}

void test_serverhello(void) {
  test_serverhello_dup_ext();
  test_serverhello_misplaced_ext();
  test_serverhello_framing_is_decode_error();
  test_serverhello_no_versions();
  test_serverhello_no_key_share();
  test_serverhello_wrong_type_alert();
  test_serverhello_alert_precedence();
  test_serverhello_body_tail();
  test_serverhello_compression_nonzero();
  test_serverhello_unknown_ext();
  test_serverhello_psk_recorded();
  test_serverhello_ext_block_tail();
  test_serverhello_key_share_trailing();
  test_serverhello_versions_len();
  test_server_hello_malformed_framing();
  test_server_hello_roundtrip();
  test_server_hello_wrong_type();
  test_server_hello_truncated();
  test_server_hello_rejects_missing_supported_versions();
  test_server_hello_rejects_non_tls13_version();
  test_server_hello_rejects_bad_legacy_version();
  test_server_hello_rejects_downgrade_sentinel();
}
