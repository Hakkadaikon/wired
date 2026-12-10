#include "tls/handshake/core/tlsdriver/tlsdriver.h"

#include "common/diag/error/codes.h"
#include "test.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/x25519.h"
#include "transport/conn/pnspace/crypto_stream/crypto_tx.h"

/* Build a minimal ServerHello (RFC 9846 4.2.3) carrying supported_versions
 * and a single x25519 key_share for pub. Returns total message length. */
static usz build_sh_td(u8* out, usz cap, const u8 pub[32]) {
  usz off      = hs_begin(out, cap, 2), block;
  out[off]     = 0x03;
  out[off + 1] = 0x03;
  for (usz i = 0; i < 32; i++) {
    out[off + 2 + i] = (u8)(0x10 + i);
  }
  out[off + 34] = 0;
  out[off + 35] = 0x13;
  out[off + 36] = 0x01;
  out[off + 37] = 0;
  block         = off + 38;
  off           = block + 2;
  out[off]      = 0x00;
  out[off + 1]  = 0x2b;
  out[off + 2]  = 0x00;
  out[off + 3]  = 2;
  out[off + 4]  = 0x03;
  out[off + 5]  = 0x04;
  off += 6;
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
  return off;
}

/* Wrap a whole TLS message in one CRYPTO frame at offset 0. */
static usz wrap_crypto(u8* out, usz cap, const u8* msg, usz n) {
  usz                   w   = 0;
  wired_obuf            ob  = obuf_of(out, cap);
  crypto_stream_emit_in ein = {0, 256};
  CHECK(crypto_stream_emit(wired_span_of(msg, n), &ein, &ob) == 1);
  w = ob.len;
  return w;
}

/* RFC 9001 4 / RFC 9846 4: a client and a server agree on the same ECDHE
 * shared secret over real TLS bytes carried in CRYPTO frames. The client's
 * real ClientHello (clienthello.c) reaches the server, who parses its
 * key_share and runs X25519 (ecdhe.c); a ServerHello (serverhello.c) returns
 * to the client, who does the same. Both derive the handshake secret. */
static void test_tlsdriver_real_ecdhe_agree(void) {
  u8        cl_priv[32], cl_pub[32], sv_priv[32], sv_pub[32];
  u8        frame[1024], sh[512];
  usz       fl, shn;
  tlsdriver cl, sv;
  const u8 *cs, *ss;

  for (usz i = 0; i < 32; i++) {
    cl_priv[i] = (u8)(1 + i);
    sv_priv[i] = (u8)(200 - i);
  }
  wired_x25519_base(cl_pub, cl_priv);
  wired_x25519_base(sv_pub, sv_priv);

  tlsdriver_init(&cl, cl_priv, cl_pub, 0);
  tlsdriver_init(&sv, sv_priv, sv_pub, 1);

  /* client -> server: real ClientHello in a CRYPTO frame */
  {
    wired_obuf ob = obuf_of(frame, sizeof(frame));
    CHECK(tlsdriver_client_hello(&cl, &ob) == 1);
    fl = ob.len;
  }
  CHECK(fl != 0);
  CHECK(tlsdriver_recv_crypto(&sv, frame, fl) == 1);
  CHECK(tlsdriver_handshake_secret_ready(&sv) == 1);

  /* server -> client: ServerHello (server's key_share) in a CRYPTO frame */
  shn = build_sh_td(sh, sizeof(sh), sv_pub);
  fl  = wrap_crypto(frame, sizeof(frame), sh, shn);
  CHECK(tlsdriver_recv_crypto(&cl, frame, fl) == 1);
  CHECK(tlsdriver_handshake_secret_ready(&cl) == 1);

  /* both reached the same shared secret over real wire bytes */
  CHECK(tlsdriver_shared_secret(&cl, &cs) == 1);
  CHECK(tlsdriver_shared_secret(&sv, &ss) == 1);
  for (usz i = 0; i < 32; i++) {
    CHECK(cs[i] == ss[i]);
  }
}

/* A garbled CRYPTO frame derives nothing. */
static void test_tlsdriver_rejects_garbage(void) {
  u8        priv[32] = {7}, pub[32], junk[8] = {0xff, 0, 0, 0, 0, 0, 0, 0};
  tlsdriver d;
  wired_x25519_base(pub, priv);
  tlsdriver_init(&d, priv, pub, 1);
  CHECK(tlsdriver_recv_crypto(&d, junk, sizeof(junk)) == 0);
  CHECK(tlsdriver_handshake_secret_ready(&d) == 0);
}

/* RFC 9000 7.5: CRYPTO data that overflows the reassembly buffer fails
 * tlsdriver_recv_crypto and records CRYPTO_BUFFER_EXCEEDED, so the
 * caller can close the connection with that error code. */
static void test_tlsdriver_crypto_overflow_reports_error_code(void) {
  u8        priv[32] = {7}, pub[32];
  tlsdriver d;
  wired_x25519_base(pub, priv);
  tlsdriver_init(&d, priv, pub, 1);

  u8 msg[REASM_CAP + 8];
  for (usz i = 0; i < sizeof(msg); i++) {
    msg[i] = 1;
  }
  u8                    frame[REASM_CAP + 64];
  wired_obuf            ob  = obuf_of(frame, sizeof(frame));
  crypto_stream_emit_in ein = {0, 512};
  CHECK(crypto_stream_emit(wired_span_of(msg, sizeof(msg)), &ein, &ob) == 1);

  CHECK(tlsdriver_recv_crypto(&d, frame, ob.len) == 0);
  CHECK(d.last_error == EC_CRYPTO_BUFFER_EXCEEDED);
}

/* RFC 7748 6.1 / RFC 9846 7.4.2: a ServerHello whose x25519 share is the
 * all-zero (low-order) point yields an all-zero shared secret, which is
 * rejected -- no handshake secret, and none readable. */
static void test_tlsdriver_low_order_share(void) {
  u8        priv[32] = {7}, pub[32], zero[32] = {0}, frame[1024], sh[512];
  usz       fl;
  tlsdriver cl;
  const u8* ss;
  wired_x25519_base(pub, priv);
  tlsdriver_init(&cl, priv, pub, 0);
  {
    wired_obuf ob = obuf_of(frame, sizeof(frame));
    CHECK(tlsdriver_client_hello(&cl, &ob) == 1);
  }
  fl = wrap_crypto(frame, sizeof(frame), sh, build_sh_td(sh, sizeof(sh), zero));
  CHECK(tlsdriver_recv_crypto(&cl, frame, fl) == 0);
  CHECK(tlsdriver_handshake_secret_ready(&cl) == 0);
  CHECK(tlsdriver_shared_secret(&cl, &ss) == 0);
}

/* The client's ServerHello (build_sh_td) with x appended after its last
 * extension (key_share, length at sh[52..53] grown by ks_grow); returns the
 * error the client records. */
static u64 tlsdriver_sh_appended_error(wired_span x, u8 ks_grow) {
  u8        priv[32] = {7}, pub[32], frame[1024], sh[512];
  usz       n, blen;
  tlsdriver cl;
  wired_x25519_base(pub, priv);
  tlsdriver_init(&cl, priv, pub, 0);
  {
    wired_obuf ob = obuf_of(frame, sizeof(frame));
    CHECK(tlsdriver_client_hello(&cl, &ob) == 1);
  }
  n    = build_sh_td(sh, sizeof(sh), pub);
  blen = ((usz)sh[42] << 8 | sh[43]) + x.n;
  bytes_memcpy(sh + n, x.p, x.n);
  sh[42] = (u8)(blen >> 8);
  sh[43] = (u8)blen;
  sh[53] += ks_grow;
  hs_finish(sh, n + x.n);
  n = wrap_crypto(frame, sizeof(frame), sh, n + x.n);
  CHECK(tlsdriver_recv_crypto(&cl, frame, n) == 0);
  return cl.last_error;
}

/* RFC 9846 4.3 / 6.2: this client never offers a PSK, so a ServerHello
 * pre_shared_key is unsupported_extension (110); trailing bytes, in the
 * block or inside key_share, are decode_error (50); ALPN, which belongs in
 * EncryptedExtensions, and a second supported_versions are
 * illegal_parameter (47). */
static void test_tlsdriver_sh_alerts(void) {
  static const u8 psk[6]  = {0x00, 0x29, 0x00, 0x02, 0x00, 0x00};
  static const u8 z[2]    = {0, 0};
  static const u8 alpn[4] = {0x00, 0x10, 0x00, 0x00};
  static const u8 sv[6]   = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
  CHECK(
      tlsdriver_sh_appended_error(wired_span_of(alpn, 4), 0) == err_crypto(47));
  CHECK(tlsdriver_sh_appended_error(wired_span_of(sv, 6), 0) == err_crypto(47));
  CHECK(
      tlsdriver_sh_appended_error(wired_span_of(psk, 6), 0) == err_crypto(110));
  CHECK(tlsdriver_sh_appended_error(wired_span_of(z, 2), 0) == err_crypto(50));
  CHECK(tlsdriver_sh_appended_error(wired_span_of(z, 1), 1) == err_crypto(50));
}

void test_tlsdriver(void) {
  test_tlsdriver_sh_alerts();
  test_tlsdriver_low_order_share();
  test_tlsdriver_real_ecdhe_agree();
  test_tlsdriver_rejects_garbage();
  test_tlsdriver_crypto_overflow_reports_error_code();
}
