/* libFuzzer harness for the DTLS server before the client is known (RFC
 * 9147, RFC 6347): the input is datagrams, each after a 2-byte length. They
 * go to a fresh server with the clock moving between them. Whatever they
 * are, no application data may come out, the association may not come up
 * (the input holds no proof of the certificate's key), and at most three
 * times the received bytes may be sent; else abort. They go as well to a
 * server that asks for a cookie, whose secrets are those of two seeds: it
 * may hold no handshake before the cookie, and only then send more than
 * that; and to one whose association is up, which must stay (RFC 9147
 * 5.11). The same input as one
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
#include "tls/dtls/dtls_cookie.c"
#include "tls/dtls/dtls_cookie13.c"
#include "tls/dtls/dtls_frag.c"
#include "tls/dtls/dtls_hello.c"
#include "tls/dtls/dtls_hs.c"
#include "tls/dtls/dtls_offer.c"
#include "tls/dtls/dtls_out.c"
#include "tls/dtls/dtls_peer.c"
#include "tls/dtls/dtls_post.c"
#include "tls/dtls/dtls_timer.c"
#include "tls/dtls/dtlsack.c"
#include "tls/dtls/dtlsck.c"
#include "tls/dtls/dtlsfl.c"
#include "tls/dtls/dtlsfl_timer.c"
#include "tls/dtls/dtlskdf.c"
#include "tls/dtls/dtlsmsg.c"
#include "tls/dtls/dtlsmsg_store.c"
#include "tls/dtls/dtlsrec.c"
#include "tls/dtls/dtlsrec_hdr13.c"
#include "tls/dtls/dtlsrec_v12.c"
#include "tls/dtls/dtlsrec_v13.c"
#include "tls/dtls/dtlspair.c"
#include "tls/handshake/core/hrr/hrr_build.c"
#include "tls/handshake/core/tls/cert.c"
#include "tls/handshake/core/tls/chguard.c"
#include "tls/handshake/core/tls/ext_algs.c"
#include "tls/handshake/core/tls/ext_block.c"
#include "tls/handshake/core/tls/ext_keyshare.c"
#include "tls/handshake/core/tls/handshake.c"
#include "tls/handshake/core/tls/x25519.c"
#include "tls/handshake/core/tls/x25519_clamp.c"
#include "tls/handshake/core/tls/x25519_fe.c"
#include "tls/handshake/roles/sflight/certmsg.c"
// clang-format on

static dtls     fz_d;
static dtlspair fz_p;
static u64      fz_in, fz_out;
static int      fz_met; /* a cookie came back; an end wipes dtls.reached */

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

/* a P-256 key and bytes in place of a certificate: nothing here parses our
 * own */
static const u8 fz_priv[32]  = {1, 2, 3, 4};
static const u8 fz_cert[300] = {0x30, 0x82, 1, 0x28};
static const u8 fz_fp[32]    = {9};

static void fz_start(void) {
  /* the clients of the seeds *_cookie, and the server they met */
  static const u8     addr[6] = {0x7f, 0x00, 0x00, 0x01, 0x1b, 0xc3};
  static const dtlsck keys    = {
      {{0x78, 0x0c, 0x6a, 0xd4, 0x0b, 0xed, 0xd5, 0xa9, 0xe1, 0xf2, 0x88,
        0x18, 0x1b, 0xbb, 0xd8, 0x21, 0x5a, 0xe3, 0xc7, 0x92, 0xac, 0xec,
        0x8d, 0x27, 0x0c, 0xe0, 0x09, 0xb4, 0xf7, 0x3b, 0x57, 0xbe},
       {0xf4, 0x97, 0x76, 0x46, 0x4c, 0xb4, 0xc4, 0xf3, 0x02, 0xdf, 0xec,
        0x4a, 0xeb, 0x5b, 0x1c, 0x96, 0xca, 0x03, 0xc3, 0x4a, 0x3f, 0x4b,
        0x7b, 0xc3, 0x43, 0xf4, 0x7b, 0x54, 0x8d, 0x70, 0x90, 0x79}},
      1000,
      2};
  static dtlsck  ck;
  const dtls_cfg cfg = {
      .priv        = fz_priv,
      .cert        = {fz_cert, sizeof fz_cert},
      .peer_fp     = fz_fp,
      .skip_cookie = 1};
  const dtls_cfg ask = {
      .priv    = fz_priv,
      .cert    = {fz_cert, sizeof fz_cert},
      .peer_fp = fz_fp,
      .cookies = &ck,
      .addr    = {addr, sizeof addr}};
  ck = keys;
  dtls_init(&fz_d, &cfg);
  dtlspair_init(&fz_p, &ask);
  fz_in = fz_out = 0;
  fz_met         = 0;
}

/* An association that is up, under keys nobody has. */
static void fz_up(int mode) {
  dtls* d     = dtlspair_now(&fz_p);
  d->rec.mode = mode;
  d->state    = DTLS_UP;
  d->rx_epoch = d->tx_epoch = mode == DTLSREC_MODE_13 ? 3 : 1;
  if (mode == DTLSREC_MODE_13) {
    dtlsrec_key13(d->rec.rx, fz_priv, 3);
    dtlsrec_key13(d->rec.tx, fz_priv, 3);
  } else {
    dtlsrec_key12(d->rec.rx, fz_priv, fz_priv);
    dtlsrec_key12(d->rec.tx, fz_priv, fz_priv);
  }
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

/* A server with the exchange holds nothing before the cookie. */
static void fz_asked(const dtls* d) {
  int held = d->rec.mode != DTLSREC_MODE_NONE || d->out.n != 0;
  fz_met |= d->reached;
  if ((!d->reached && held) || (!fz_met && fz_out > 3 * fz_in)) {
    abort();
  }
}

static void fz_pair(const u8* p, usz n, u64 now, int up) {
  static const dtls_io io = {0, fz_send, fz_data};
  const dtls*          d  = &fz_p.d[up];
  u8*                  b  = malloc(n ? n : 1);
  if (!b) {
    return;
  }
  memcpy(b, p, n);
  fz_in += n;
  if (dtlspair_on_dgram(&fz_p, now, wired_mspan_of(b, n), &io)) {
    abort();
  }
  free(b);
  fz_asked(d);
  dtlspair_tick(&fz_p, now + 450, &io);
  fz_asked(d);
  if ((dtls_state(dtlspair_now(&fz_p)) == DTLS_UP) != up) {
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

/* The next datagram of the input; -1 after the last. */
static long fz_next(const u8* data, usz size, usz* at, const u8** q) {
  usz n;
  if (*at + 2 > size) {
    return -1;
  }
  n  = be_get_be16(data + *at);
  *q = data + *at + 2;
  n  = n < size - *at - 2 ? n : size - *at - 2;
  *at += 2 + n;
  return (long)n;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8*       p  = malloc(size ? size : 1);
  usz       at = 0;
  u64       now;
  const u8* q;
  long      n;
  if (!p) {
    return 0;
  }
  memcpy(p, data, size);
  fz_hello(p, size);
  free(p);
  fz_start();
  for (now = 1000; (n = fz_next(data, size, &at, &q)) >= 0; now += 500) {
    fz_dgram(q, (usz)n, now);
  }
  for (int up = 0; up < 3; up++) { /* not, with 1.2, with 1.3 */
    fz_start();
    if (up) {
      fz_up(up);
    }
    for (now = 1000, at = 0; (n = fz_next(data, size, &at, &q)) >= 0;
         now += 500) {
      fz_pair(q, (usz)n, now, up != 0);
    }
  }
  return 0;
}
