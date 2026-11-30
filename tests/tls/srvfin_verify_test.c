#include "ngtcp2_aes256_golden.h"
#include "test.h"
#include "tls/handshake/core/sdrv/sdrv.h"
#include "tls/handshake/core/tls/cipher.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/srvfin/verify.h"

/* The production check under TLS_AES_128_GCM_SHA256 (SHA-256). */
static int srvfint_check_client_finished(
    wired_span msg, const u8* secret, const u8* th) {
  return srvfin_verify_client_finished_suite(
      TLS_AES_128_GCM_SHA256, msg, secret, th);
}

static void srvfint_sdrv_init(sdrv* s) {
  u8 srv_priv[32], srv_pub[32], cert_priv[32];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(s, &din);
  }
}

/* RFC 8446 9.1 / 4.4.1 / 4.4.4 against a real peer: the ngtcp2 ClientHello
 * offering only TLS_AES_256_GCM_SHA384 goes through the server driver, which
 * selects 0x1302; the captured ServerHello and server flight are then folded
 * into the driver's own transcript, and ngtcp2's Finished verifies under
 * SHA-384 with the client handshake secret from its keys.log. The server's
 * ECDHE share and signature were random in that run, so the secret comes
 * from the key log rather than from this driver's key schedule. */
static void test_srvfin_ngtcp2_aes256_trace(void) {
  sdrv s;
  u8   th[TLS_HASH_MAX];
  srvfint_sdrv_init(&s);
  CHECK(
      sdrv_recv_client_hello(&s, ngtcp2_aes256_ch, sizeof ngtcp2_aes256_ch) ==
      1);
  CHECK(s.cipher_suite == TLS_AES_256_GCM_SHA384);
  transcript_add(&s.tr, ngtcp2_aes256_sh, sizeof ngtcp2_aes256_sh);
  transcript_add(&s.tr, ngtcp2_aes256_flight, sizeof ngtcp2_aes256_flight);
  transcript_hash_suite(&s.tr, s.cipher_suite, th);
  CHECK(
      srvfin_verify_client_finished_suite(
          s.cipher_suite,
          wired_span_of(ngtcp2_aes256_cfin, sizeof ngtcp2_aes256_cfin),
          ngtcp2_aes256_c_hs, th) == 1);
}

/* Build a client Finished message the way the client would: verify_data =
 * HMAC(HKDF-Expand-Label(client_hs_secret, "finished"), transcript_hash),
 * wrapped in a handshake header (type 20). The server must accept it and
 * reject any tampered byte, wrong type, or wrong length. */
void test_srvfin_verify(void) {
  u8 secret[HKDF_PRK];
  u8 th[SHA256_DIGEST];
  for (usz i = 0; i < HKDF_PRK; i++) {
    secret[i] = (u8)(i + 7);
  }
  for (usz i = 0; i < SHA256_DIGEST; i++) {
    th[i] = (u8)(0x30 + i);
  }

  /* client side: hand-build the Finished message */
  u8  msg[64];
  usz off = hs_begin(msg, sizeof msg, HS_FINISHED);
  tls_finished_verify_data(secret, th, msg + off);
  usz total = off + TLS_VERIFY_DATA;
  hs_finish(msg, total);

  /* round-trip: server accepts the genuine Finished */
  CHECK(
      srvfint_check_client_finished(wired_span_of(msg, total), secret, th) ==
      1);

  /* tampered verify_data is rejected */
  u8 bad[64];
  for (usz i = 0; i < total; i++) {
    bad[i] = msg[i];
  }
  bad[off] ^= 0x01;
  CHECK(
      srvfint_check_client_finished(wired_span_of(bad, total), secret, th) ==
      0);

  /* a different transcript hash does not verify */
  u8 th2[SHA256_DIGEST];
  for (usz i = 0; i < SHA256_DIGEST; i++) {
    th2[i] = th[i];
  }
  th2[0] ^= 0xFF;
  CHECK(
      srvfint_check_client_finished(wired_span_of(msg, total), secret, th2) ==
      0);

  /* wrong handshake type (not Finished) is rejected */
  u8 wt[64];
  for (usz i = 0; i < total; i++) {
    wt[i] = msg[i];
  }
  wt[0] = HS_CLIENT_HELLO;
  CHECK(
      srvfint_check_client_finished(wired_span_of(wt, total), secret, th) == 0);

  /* truncated message (body shorter than verify_data) is rejected */
  CHECK(
      srvfint_check_client_finished(
          wired_span_of(msg, total - 1), secret, th) == 0);

  /* wrong body length: a Finished header claiming 16-byte body */
  u8  shortmsg[32];
  usz so = hs_begin(shortmsg, sizeof shortmsg, HS_FINISHED);
  for (usz i = 0; i < 16; i++) {
    shortmsg[so + i] = 0;
  }
  hs_finish(shortmsg, so + 16);
  CHECK(
      srvfint_check_client_finished(
          wired_span_of(shortmsg, so + 16), secret, th) == 0);
  test_srvfin_ngtcp2_aes256_trace();
}
