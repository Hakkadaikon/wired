/* libFuzzer harness for the DTLS server before the client is known (RFC
 * 9147, RFC 6347): the input is datagrams, each after a 2-byte length. They
 * go to a fresh server with the clock moving between them. Whatever they
 * are, no application data may come out, the association may not come up
 * (the input holds no proof of the certificate's key), and at most three
 * times the received bytes may be sent; else abort. The same input as one
 * ClientHello body goes straight to the parser as well, whose views must
 * lie inside it. Hosted build only -- mirrors tests/run.c's unity-include
 * style, but this file itself may use the standard library since it lives
 * outside src/. Seeds: fuzz/corpus/fuzz_dtls/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// clang-format off
#include "common/platform/rng/rng.c"
#include "crypto/asymmetric/ecc/cvecdsa/cvecdsa.c"
#include "crypto/asymmetric/ecc/cvecdsa/signed.c"
#include "crypto/asymmetric/ecc/ecdsasig/der_int.c"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.c"
#include "crypto/asymmetric/ecc/p256/ecdsa_verify.c"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.c"
#include "crypto/asymmetric/ecc/p256/p256_field.c"
#include "crypto/asymmetric/ecc/p256/p256_field_fe.c"
#include "crypto/asymmetric/ecc/p256/p256_field_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_field_mont.c"
#include "crypto/asymmetric/ecc/p256/p256_field_p256.c"
#include "crypto/asymmetric/ecc/p256/p256_field_p256_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_point.c"
#include "crypto/asymmetric/ecc/p256/p256_point_add.c"
#include "crypto/asymmetric/ecc/p256/p256_point_ec.c"
#include "crypto/asymmetric/ecc/p256/p256_point_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_point_jac.c"
#include "crypto/asymmetric/ecc/p256fixed/p256fixed.c"
#include "crypto/asymmetric/ecc/p256fixed/p256fixed_table.c"
#include "crypto/asymmetric/ecc/p256sign/rfc6979.c"
#include "crypto/asymmetric/ecc/p256sign/sign.c"
#include "crypto/kdf/hkdf/hkdf.c"
#include "crypto/kdf/hkdf/hkdf_expand.c"
#include "crypto/pki/cert/certreq/certreq.c"
#include "crypto/pki/cert/selfcert/derenc.c"
#include "crypto/pki/encoding/asn1/der.c"
#include "crypto/pki/encoding/asn1/derseq.c"
#include "crypto/pki/encoding/asn1/derval.c"
#include "crypto/pki/encoding/x509/ec_pubkey.c"
#include "crypto/pki/encoding/x509/spki.c"
#include "crypto/pki/encoding/x509/x509.c"
#include "crypto/pki/encoding/x509/x509_cursor.c"
#include "crypto/pki/encoding/x509/x509_ext.c"
#include "crypto/pki/encoding/x509/x509_ext_crit.c"
#include "crypto/symmetric/aead/aes/aes.c"
#include "crypto/symmetric/aead/aes/aes_sbox.c"
#include "crypto/symmetric/aead/aes/aes_shift.c"
#include "crypto/symmetric/aead/gcm/gcm.c"
#include "crypto/symmetric/aead/gcm/gcm_ctr.c"
#include "crypto/symmetric/aead/gcm/gcm_gcm256.c"
#include "crypto/symmetric/aead/gcm/gcm_gcm256x86.c"
#include "crypto/symmetric/aead/gcm/gcm_key.c"
#include "crypto/symmetric/aead/gcm/gcm_open.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_aes.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ctr.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ghash.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_load.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_seal.c"
#include "crypto/symmetric/hash/hash/hmac.c"
#include "crypto/symmetric/hash/hash/sha256.c"
#include "crypto/symmetric/hash/hash/sha384.c"
#include "crypto/symmetric/hash/hash/sha512.c"
#include "crypto/symmetric/hash/hash/sha512_put.c"
#include "tls/dtls/dtls.c"
#include "tls/dtls/dtls12.c"
#include "tls/dtls/dtls12_hello.c"
#include "tls/dtls/dtls12_offer.c"
#include "tls/dtls/dtls13.c"
#include "tls/dtls/dtls13_flight.c"
#include "tls/dtls/dtls13_offer.c"
#include "tls/dtls/dtls_frag.c"
#include "tls/dtls/dtls_hello.c"
#include "tls/dtls/dtls_hs.c"
#include "tls/dtls/dtls_offer.c"
#include "tls/dtls/dtls_out.c"
#include "tls/dtls/dtls_peer.c"
#include "tls/dtls/dtls_post.c"
#include "tls/dtls/dtls_timer.c"
#include "tls/dtls/dtlsack.c"
#include "tls/dtls/dtlsfl.c"
#include "tls/dtls/dtlskdf.c"
#include "tls/dtls/dtlsmsg.c"
#include "tls/dtls/dtlsmsg_store.c"
#include "tls/dtls/dtlsrec.c"
#include "tls/dtls/dtlsrec_hdr13.c"
#include "tls/dtls/dtlsrec_v12.c"
#include "tls/dtls/dtlsrec_v13.c"
#include "tls/handshake/core/tls/cert.c"
#include "tls/handshake/core/tls/chguard.c"
#include "tls/handshake/core/tls/ext_algs.c"
#include "tls/handshake/core/tls/ext_keyshare.c"
#include "tls/handshake/core/tls/handshake.c"
#include "tls/handshake/core/tls/x25519.c"
#include "tls/handshake/core/tls/x25519_clamp.c"
#include "tls/handshake/core/tls/x25519_fe.c"
#include "tls/handshake/roles/sflight/certmsg.c"
// clang-format on

static dtls fz_d;
static u64  fz_in, fz_out;

static void fz_send(void* ctx, wired_span dg) {
  (void)ctx;
  fz_out += dg.n;
  if (dg.n == 0 || dg.n > DTLS_MTU) {
    abort();
  }
}

static void fz_data(void* ctx, wired_span app) {
  (void)ctx;
  (void)app;
  abort();
}

static void fz_start(void) {
  /* a P-256 key and bytes in place of a certificate: nothing here parses
   * our own */
  static const u8       priv[32]  = {1, 2, 3, 4};
  static const u8       cert[300] = {0x30, 0x82, 1, 0x28};
  static const u8       fp[32]    = {9};
  static const dtls_cfg cfg       = {priv, {cert, sizeof cert}, fp};
  dtls_init(&fz_d, &cfg);
  fz_in = fz_out = 0;
}

/* One datagram in memory of exactly its size, then two timer runs. */
static void fz_dgram(const u8* p, usz n, u64 now) {
  static const dtls_io io = {0, fz_send, fz_data};
  u8*                  b  = malloc(n ? n : 1);
  if (!b) {
    return;
  }
  memcpy(b, p, n);
  fz_in += n;
  dtls_on_dgram(&fz_d, now, wired_mspan_of(b, n), &io);
  free(b);
  dtls_tick(&fz_d, now + 150, &io);
  dtls_tick(&fz_d, now + 450, &io);
  if (dtls_state(&fz_d) == DTLS_UP || fz_out > 3 * fz_in) {
    abort();
  }
}

static void fz_inside(wired_span in, wired_span v) {
  if (v.n && (v.p < in.p || v.p + v.n > in.p + in.n)) {
    abort();
  }
}

static void fz_hello(const u8* p, usz n) {
  dtls_ch    ch;
  wired_span in = wired_span_of(p, n);
  if (dtls_ch_read(in, &ch)) {
    return;
  }
  fz_inside(in, ch.cookie);
  fz_inside(in, ch.suites);
  fz_inside(in, ch.comp);
  fz_inside(in, ch.exts);
  (void)dtls_ch_version(&ch);
  (void)dtls_ch_media(&ch);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8* p  = malloc(size ? size : 1);
  usz at = 0;
  u64 now;
  if (!p) {
    return 0;
  }
  memcpy(p, data, size);
  fz_hello(p, size);
  free(p);
  fz_start();
  for (now = 1000; at + 2 <= size; now += 500) {
    usz n = be_get_be16(data + at);
    at += 2;
    n = n < size - at ? n : size - at;
    fz_dgram(data + at, n, now);
    at += n;
  }
  return 0;
}
