#include "ch_cookie.h"
#include "ch_groups.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "common/diag/error/error.h"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "ee_find.h"
#include "ngtcp2_aes256_golden.h"
#include "ngtcp2_hrrpsk_golden.h"
#include "rfc8448_golden.h"
#include "test.h"
#include "tls/handshake/core/hrr/hrr_build.h"
#include "tls/handshake/core/hrr/hrr_detect.h"
#include "tls/handshake/core/sdrv/sdrv.h"
#include "tls/handshake/core/tls/cipher.h"
#include "tls/handshake/core/tls/clienthello.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/suitehash.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/handshake/core/tls/x25519.h"

/* RFC 8446 4.1.4 / 4.4.1: HelloRetryRequest sent when the ClientHello's
 * key_share does not offer this driver's only supported group (x25519), the
 * post-HRR ClientHello2 cipher_suite check, and the message_hash transcript
 * transform. */

/* Fixed offset of the key_share extension's group field within a ClientHello
 * built by sdrv_test_client_hello (sdrv_test.c's SDRV_TEST_KEYSHARE_TYPE_OFF
 * doc): type(2) ext_len(2) shares_len(2) group(2) at type_off+6. */
#define SDRV_HRR_KEYSHARE_TYPE_OFF 74
#define SDRV_HRR_KEYSHARE_GROUP_OFF (SDRV_HRR_KEYSHARE_TYPE_OFF + 6)

/* RFC 8446 4.1.2: the single cipher_suites entry's message offset (see
 * sdrv_test.c's SDRV_TEST_CIPHER_SUITE_OFF doc). */
#define SDRV_HRR_CIPHER_SUITE_OFF 41

static usz sdrv_hrr_build_ch(
    u8* ch, usz cap, const u8* cli_pub, const u8* srv_random) {
  return tls_client_hello(
      &(clienthello_in){
          srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0)},
      &(wired_obuf){ch, cap, 0});
}

/* Overwrite the key_share group field so the ClientHello no longer offers
 * x25519 -- the only group this driver supports, so this is exactly the
 * condition sdrv_recv_client_hello must recognise as "need an HRR". */
static void sdrv_hrr_drop_x25519(u8* ch) {
  ch[SDRV_HRR_KEYSHARE_GROUP_OFF]     = (u8)(GROUP_SECP256R1 >> 8);
  ch[SDRV_HRR_KEYSHARE_GROUP_OFF + 1] = (u8)GROUP_SECP256R1;
}

static void sdrv_hrr_set_suite(u8* ch, u16 suite) {
  ch[SDRV_HRR_CIPHER_SUITE_OFF]     = (u8)(suite >> 8);
  ch[SDRV_HRR_CIPHER_SUITE_OFF + 1] = (u8)suite;
}

static void sdrv_hrr_init_any(sdrv* s) {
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

/* A well-formed key/random fixture shared by the tests below: a client
 * key pair and server random, common to every scenario. */
typedef struct {
  u8 cli_pub[32];
  u8 srv_random[32];
} sdrv_hrr_fixture;

static void sdrv_hrr_fixture_init(sdrv_hrr_fixture* f) {
  u8 cli_priv[32];
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]      = (u8)(i + 1);
    f->srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(f->cli_pub, cli_priv);
}

/* (a) A normal ClientHello (real x25519 key_share) is accepted exactly as
 * before, with no HRR pending -- the pre-existing non-HRR path must not
 * regress. */
static void test_sdrv_hrr_normal_ch_no_hrr_pending(void) {
  sdrv_hrr_fixture f;
  u8               ch[512];
  usz              ch_len;
  sdrv             s;
  sdrv_hrr_fixture_init(&f);
  ch_len = sdrv_hrr_build_ch(ch, sizeof(ch), f.cli_pub, f.srv_random);
  CHECK(ch_len != 0);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len) == 1);
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* (b) A ClientHello offering only secp256r1 (no x25519) arms HRR, and
 * sdrv_build_hrr emits a real HelloRetryRequest recognised by
 * hrr_is_hello_retry. */
static void test_sdrv_hrr_no_x25519_triggers_hrr(void) {
  sdrv_hrr_fixture f;
  u8               ch[512], hrr[256];
  usz              ch_len;
  sdrv             s;
  wired_obuf       hob = obuf_of(hrr, sizeof(hrr));
  sdrv_hrr_fixture_init(&f);
  ch_len = sdrv_hrr_build_ch(ch, sizeof(ch), f.cli_pub, f.srv_random);
  CHECK(ch_len != 0);
  sdrv_hrr_drop_x25519(ch);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len) == 1);
  CHECK(sdrv_hrr_pending(&s) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);
  CHECK(hrr_is_hello_retry(hrr, hob.len) == 1);
}

/* (c) A post-HRR ClientHello2 offering the same cipher_suite as
 * ClientHello1 negotiated is accepted, clearing hrr_pending again. */
static void test_sdrv_hrr_second_ch_same_cipher_accepted(void) {
  sdrv_hrr_fixture f;
  u8               ch1[512], ch2[512], hrr[256];
  usz              ch1_len, ch2_len;
  sdrv             s;
  wired_obuf       hob = obuf_of(hrr, sizeof(hrr));
  sdrv_hrr_fixture_init(&f);
  ch1_len = sdrv_hrr_build_ch(ch1, sizeof(ch1), f.cli_pub, f.srv_random);
  CHECK(ch1_len != 0);
  sdrv_hrr_drop_x25519(ch1);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch1, ch1_len) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);

  ch2_len = sdrv_hrr_build_ch(ch2, sizeof(ch2), f.cli_pub, f.srv_random);
  CHECK(ch2_len != 0);
  ch2_len = test_ch_add_cookie(ch2, ch2_len, sizeof ch2, s.hrr_cookie);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* (d) A post-HRR ClientHello2 offering a DIFFERENT cipher_suite than
 * ClientHello1 negotiated is rejected (RFC 8446 4.1.2). */
static void test_sdrv_hrr_second_ch_diff_cipher_rejected(void) {
  sdrv_hrr_fixture f;
  u8               ch1[512], ch2[512], hrr[256];
  usz              ch1_len, ch2_len;
  sdrv             s;
  wired_obuf       hob = obuf_of(hrr, sizeof(hrr));
  sdrv_hrr_fixture_init(&f);
  ch1_len = sdrv_hrr_build_ch(ch1, sizeof(ch1), f.cli_pub, f.srv_random);
  CHECK(ch1_len != 0);
  sdrv_hrr_drop_x25519(ch1);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch1, ch1_len) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);

  ch2_len = sdrv_hrr_build_ch(ch2, sizeof(ch2), f.cli_pub, f.srv_random);
  CHECK(ch2_len != 0);
  ch2_len = test_ch_add_cookie(ch2, ch2_len, sizeof ch2, s.hrr_cookie);
  sdrv_hrr_set_suite(ch2, TLS_CHACHA20_POLY1305_SHA256);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 0);
}

/* (e) RFC 8446 4.4.1: after sdrv_build_hrr, the transcript equals
 * Hash-chain(message_hash(Hash(ClientHello1)) || HRR), not raw
 * ClientHello1 || HRR -- proven by recomputing the expected transcript hash
 * independently and comparing to the driver's own. */
static void test_sdrv_hrr_transcript_uses_message_hash(void) {
  sdrv_hrr_fixture f;
  u8               ch1[512], hrr[256];
  usz              ch1_len;
  sdrv             s;
  wired_obuf       hob = obuf_of(hrr, sizeof(hrr));
  u8               ch1_hash[32], mh[36], expect[32], got[32];
  usz              mh_len;
  transcript       expect_tr;

  sdrv_hrr_fixture_init(&f);
  ch1_len = sdrv_hrr_build_ch(ch1, sizeof(ch1), f.cli_pub, f.srv_random);
  CHECK(ch1_len != 0);
  sdrv_hrr_drop_x25519(ch1);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch1, ch1_len) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);

  wired_sha256(ch1, ch1_len, ch1_hash);
  mh_len = hrr_message_hash(ch1_hash, 32, mh, sizeof(mh));
  CHECK(mh_len == 36);
  transcript_init(&expect_tr);
  transcript_add(&expect_tr, mh, mh_len);
  transcript_add(&expect_tr, hrr, hob.len);
  transcript_hash(&expect_tr, expect);
  transcript_hash(&s.tr, got);
  for (int i = 0; i < 32; i++) {
    CHECK(expect[i] == got[i]);
  }
}

/* RFC 8446 4.4.1 under TLS_AES_256_GCM_SHA384: message_hash carries
 * SHA-384(ClientHello1) (length 48) and the transcript runs over SHA-384 --
 * recomputed with the raw SHA-384 primitive. */
static void test_sdrv_hrr_message_hash_sha384(void) {
  sdrv_hrr_fixture f;
  u8               ch1[512], hrr[256], mh[4 + 48], expect[48], got[48];
  usz              ch1_len;
  sdrv             s;
  wired_obuf       hob = obuf_of(hrr, sizeof(hrr));
  sha512_ctx       h;
  sdrv_hrr_fixture_init(&f);
  ch1_len = sdrv_hrr_build_ch(ch1, sizeof(ch1), f.cli_pub, f.srv_random);
  sdrv_hrr_drop_x25519(ch1);
  sdrv_hrr_set_suite(ch1, TLS_AES_256_GCM_SHA384);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch1, ch1_len) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);
  mh[0] = 254;
  mh[1] = 0;
  mh[2] = 0;
  mh[3] = 48;
  sha384(ch1, ch1_len, mh + 4);
  sha384_init(&h);
  sha512_update(&h, mh, sizeof mh);
  sha512_update(&h, hrr, hob.len);
  sha384_final(&h, expect);
  transcript_hash_suite(&s.tr, TLS_AES_256_GCM_SHA384, got);
  CHECK(ct_diffn(expect, got, 48) == 0);
}

/* (f) RFC 8446 4.1.4: a client MUST NOT be sent a second HelloRetryRequest
 * -- a post-HRR ClientHello2 that still carries no usable key_share is
 * rejected outright (illegal_parameter, alert 47), never re-armed for
 * another HRR. */
static void test_sdrv_hrr_second_ch_still_no_share_rejected(void) {
  sdrv_hrr_fixture f;
  u8               ch1[512], ch2[512], hrr[256];
  usz              ch1_len, ch2_len;
  sdrv             s;
  wired_obuf       hob = obuf_of(hrr, sizeof(hrr));
  sdrv_hrr_fixture_init(&f);
  ch1_len = sdrv_hrr_build_ch(ch1, sizeof(ch1), f.cli_pub, f.srv_random);
  CHECK(ch1_len != 0);
  sdrv_hrr_drop_x25519(ch1);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch1, ch1_len) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);

  ch2_len = sdrv_hrr_build_ch(ch2, sizeof(ch2), f.cli_pub, f.srv_random);
  CHECK(ch2_len != 0);
  ch2_len = test_ch_add_cookie(ch2, ch2_len, sizeof ch2, s.hrr_cookie);
  sdrv_hrr_drop_x25519(ch2); /* the client ignored the HRR's group */
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 0);
  CHECK(sdrv_hrr_pending(&s) == 0); /* no second HRR armed */
  CHECK(sdrv_last_error(&s) == err_crypto(47));
}

/* RFC 8446 4.2.7: accepting a secp256r1-only share when this server prefers
 * x25519 sends supported_groups in EncryptedExtensions, listing every group
 * it supports in its order: 00 04 | 00 1d (x25519) | 00 17 (secp256r1). */
static void sdrv_hrr_check_ee_groups(sdrv* s) {
  static const u8 want[6] = {0x00, 0x04, 0x00, 0x1d, 0x00, 0x17};
  u8              sh[512], fl[4096], rnd[32] = {0};
  wired_obuf      sh_ob = obuf_of(sh, sizeof sh);
  wired_obuf      fl_ob = obuf_of(fl, sizeof fl);
  sdrv_flight_out fo    = {&sh_ob, &fl_ob};
  wired_span      g;
  CHECK(sdrv_build_server_flight(s, rnd, &fo));
  CHECK(ee_find(fl, 0x000a, &g));
  CHECK(g.n == sizeof want);
  for (usz i = 0; i < g.n && i < sizeof want; i++) {
    CHECK(g.p[i] == want[i]);
  }
}

static const u8 sdrv_hrr_picoquic_ch[] = {
    0x01, 0x00, 0x01, 0x23, 0x03, 0x03, 0x49, 0x19, 0x15, 0x4d, 0xeb, 0xf9,
    0x3a, 0x86, 0x6a, 0xd9, 0x38, 0x0c, 0x2d, 0x42, 0x8d, 0x3c, 0x84, 0x55,
    0x8d, 0x48, 0xa7, 0x2e, 0x38, 0xe7, 0x14, 0xa8, 0xa1, 0x6a, 0x95, 0xa9,
    0x48, 0x35, 0x00, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0x01,
    0x00, 0x00, 0xf4, 0x00, 0x33, 0x00, 0x47, 0x00, 0x45, 0x00, 0x17, 0x00,
    0x41, 0x04, 0x76, 0x19, 0xba, 0xec, 0x55, 0xce, 0x49, 0x1e, 0xdc, 0xf6,
    0x17, 0x7f, 0xac, 0xed, 0xb0, 0x33, 0x1c, 0x30, 0x31, 0x92, 0x5a, 0xd2,
    0x6e, 0x56, 0xf0, 0x9f, 0xb7, 0x5c, 0xa6, 0xb2, 0x38, 0x1e, 0x86, 0x3a,
    0x97, 0x96, 0xb7, 0x26, 0x28, 0x80, 0x15, 0xe8, 0xc8, 0x58, 0xa5, 0xf4,
    0x0e, 0x75, 0xca, 0x83, 0x0e, 0x63, 0xa8, 0xa0, 0x73, 0x9a, 0x03, 0xc0,
    0xc6, 0xed, 0xf3, 0xee, 0x40, 0xdd, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0a,
    0x00, 0x00, 0x07, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x34, 0x00, 0x10,
    0x00, 0x0d, 0x00, 0x0b, 0x0a, 0x68, 0x71, 0x2d, 0x69, 0x6e, 0x74, 0x65,
    0x72, 0x6f, 0x70, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, 0x00, 0x0d,
    0x00, 0x0a, 0x00, 0x08, 0x08, 0x04, 0x04, 0x03, 0x04, 0x01, 0x02, 0x01,
    0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x1d, 0x00, 0x39,
    0x00, 0x5f, 0x05, 0x04, 0x80, 0x20, 0x00, 0x00, 0x04, 0x04, 0x80, 0x10,
    0x00, 0x00, 0x08, 0x02, 0x42, 0x00, 0x01, 0x04, 0x80, 0x02, 0xbf, 0x20,
    0x03, 0x02, 0x45, 0xa0, 0x09, 0x02, 0x42, 0x00, 0x06, 0x04, 0x80, 0x01,
    0x00, 0x63, 0x07, 0x04, 0x80, 0x00, 0xff, 0xff, 0x0e, 0x01, 0x08, 0x0b,
    0x01, 0x0a, 0x0f, 0x08, 0xff, 0x32, 0x6b, 0xf2, 0xda, 0x67, 0x4c, 0xa8,
    0x20, 0x02, 0x45, 0xfc, 0x59, 0x89, 0x04, 0x80, 0x00, 0x78, 0xdc, 0xc0,
    0x00, 0x00, 0x00, 0xff, 0x04, 0xde, 0x1b, 0x02, 0x43, 0xe8, 0x80, 0x00,
    0x71, 0x58, 0x01, 0x03, 0xc0, 0x17, 0xf7, 0x58, 0x6d, 0x2c, 0xb5, 0x71,
    0x00, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01};

/* Pinned real-peer ClientHello (picoquic, captured 2026-08-21 from the
 * interop runner's handshake case): key_share carries only secp256r1 while
 * supported_groups offers [secp256r1, x25519] -- the exact shape that took
 * every picoquic testcase down with a 0x128 close before the HRR path was
 * wired. Now that this driver speaks P-256 ECDHE directly (RFC 8446 4.2.8,
 * kwik offers nothing else), the valid secp256r1 share is accepted in one
 * round trip: no HRR, the connection's group switched to secp256r1. */
static void test_sdrv_hrr_picoquic_client_hello_arms_hrr(void) {
  sdrv s;
  sdrv_hrr_init_any(&s);
  CHECK(
      sdrv_recv_client_hello(
          &s, sdrv_hrr_picoquic_ch, sizeof sdrv_hrr_picoquic_ch) == 1);
  CHECK(sdrv_hrr_pending(&s) == 0);
  CHECK(sdrv_last_error(&s) == 0);
  CHECK(s.group == GROUP_SECP256R1);
  sdrv_hrr_check_ee_groups(&s);
}

/* (g) RFC 8446 4.1.4: the HRR carries the cipher_suite negotiated from
 * ClientHello1 -- a ChaCha20-only client must see ChaCha20 echoed, not a
 * fixed AES suite (picoquic's chacha20 case closed with illegal_parameter
 * on exactly that mismatch). The suite sits at msg offset 39: header(4) +
 * legacy_version(2) + random(32) + empty session_id(1). */
static void test_sdrv_hrr_echoes_negotiated_cipher(void) {
  sdrv_hrr_fixture f;
  u8               ch[512], hrr[256];
  usz              ch_len;
  sdrv             s;
  wired_obuf       hob = obuf_of(hrr, sizeof(hrr));
  sdrv_hrr_fixture_init(&f);
  ch_len = sdrv_hrr_build_ch(ch, sizeof(ch), f.cli_pub, f.srv_random);
  CHECK(ch_len != 0);
  sdrv_hrr_set_suite(ch, TLS_CHACHA20_POLY1305_SHA256);
  sdrv_hrr_drop_x25519(ch);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);
  CHECK(((u16)hrr[39] << 8 | hrr[40]) == (u16)TLS_CHACHA20_POLY1305_SHA256);
}

/* RFC 8446 4.2.8: a ClientHello whose ONLY key_share is a real secp256r1
 * point (kwik's shape: supported_groups = {secp256r1}, no x25519 anywhere)
 * is accepted directly -- no HRR (there is no x25519 to steer to), the
 * connection's ECDHE group switched to secp256r1. The fake-share tests
 * above still arm HRR because their "secp256r1" share is 32 x25519 bytes,
 * which fails SEC1 decoding. */
static void test_sdrv_hrr_p256_only_ch_accepted(void) {
  u8         cli_priv[32], cli_pub[65], srv_random[32];
  u8         ch[512];
  usz        ch_len;
  sdrv       s;
  wired_obuf ob = obuf_of(ch, sizeof(ch));
  CHECK(p256_keygen(cli_priv));
  CHECK(p256_pubkey_encode(cli_pub, cli_priv));
  for (usz i = 0; i < 32; i++) {
    srv_random[i] = (u8)(0xa0 + i);
  }
  CHECK(tls_client_hello_group(
      &(clienthello_group_in){
          srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0),
          GROUP_SECP256R1, 65},
      &ob));
  ch_len = ob.len;
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len) == 1);
  CHECK(sdrv_hrr_pending(&s) == 0);
  CHECK(s.group == GROUP_SECP256R1);
}

/* RFC 9846 4.3.8.2 / SEC1 3.2.2.1 (V-0700): a secp256r1-only ClientHello
 * whose share is off the curve (y's low bit flipped) is never taken: the
 * group stays x25519 and the ClientHello is refused with illegal_parameter,
 * so the point never reaches ec_mul. */
static void test_sdrv_hrr_p256_off_curve_share_refused(void) {
  u8         cli_priv[32], cli_pub[65], srv_random[32] = {0};
  u8         ch[512];
  sdrv       s;
  wired_obuf ob = obuf_of(ch, sizeof(ch));
  CHECK(p256_keygen(cli_priv));
  CHECK(p256_pubkey_encode(cli_pub, cli_priv));
  cli_pub[64] ^= 1;
  CHECK(tls_client_hello_group(
      &(clienthello_group_in){
          srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0),
          GROUP_SECP256R1, 65},
      &ob));
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, ob.len) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(47));
  CHECK(s.group != GROUP_SECP256R1);
}

/* RFC 7748 6.1 / RFC 8446 7.4.2 (V-0662, V-0719): an x25519 share of
 * u = 0 (a low-order point) yields an all-zero shared secret, so the server
 * flight -- and with it the handshake -- fails instead of keying on it. */
static void test_sdrv_hrr_x25519_low_order_share_fails_flight(void) {
  u8              zero_pub[32] = {0}, rnd[32] = {0}, ch[512];
  u8              sh[512], fl[4096];
  usz             ch_len;
  sdrv            s;
  wired_obuf      sh_ob = obuf_of(sh, sizeof sh);
  wired_obuf      fl_ob = obuf_of(fl, sizeof fl);
  sdrv_flight_out fo    = {&sh_ob, &fl_ob};
  ch_len                = sdrv_hrr_build_ch(ch, sizeof(ch), zero_pub, rnd);
  CHECK(ch_len != 0);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len) == 1);
  CHECK(sdrv_build_server_flight(&s, rnd, &fo) == 0);
}

/* RFC 8446 4.1.4: ClientHello1 offering no x25519 share, answered with an
 * HRR built into hrr (256 bytes); returns the HRR length. */
static usz sdrv_hrr_round1(sdrv* s, const sdrv_hrr_fixture* f, u8* hrr) {
  u8         ch1[512];
  wired_obuf hob = obuf_of(hrr, 256);
  usz        n = sdrv_hrr_build_ch(ch1, sizeof ch1, f->cli_pub, f->srv_random);
  CHECK(n != 0);
  sdrv_hrr_drop_x25519(ch1);
  sdrv_hrr_init_any(s);
  CHECK(sdrv_recv_client_hello(s, ch1, n) == 1);
  CHECK(sdrv_build_hrr(s, &hob) == 1);
  return hob.len;
}

/* The HRR's cookie: its last extension (hrr_build appends it last), whose
 * TLV header 002c 0012 0010 precedes the 16 cookie bytes. */
static const u8* sdrv_hrr_cookie_of(const u8* hrr, usz n) {
  static const u8 hdr[6] = {0x00, 0x2c, 0x00, 0x12, 0x00, 0x10};
  for (usz i = 0; i < 6; i++) {
    CHECK(hrr[n - 22 + i] == hdr[i]);
  }
  return hrr + n - 16;
}

/* ClientHello2: x25519 share restored, echoing ck (0 = no cookie). */
static usz sdrv_hrr_ch2(const sdrv_hrr_fixture* f, const u8* ck, u8* ch2) {
  usz n = sdrv_hrr_build_ch(ch2, 512, f->cli_pub, f->srv_random);
  CHECK(n != 0);
  return ck ? test_ch_add_cookie(ch2, n, 512, ck) : n;
}

/* RFC 8446 4.2.2 / 4.4.1: the HRR carries a cookie; ClientHello2 echoing it
 * is accepted, the transcript is message_hash(CH1) || HRR || CH2, and the
 * server flight builds. */
static void test_sdrv_hrr_cookie_round_trip(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               ch1[512], ch2[512], hrr[256], mh[36], h[32], got[32];
  u8               sh[512], fl[4096], rnd[32] = {0};
  wired_obuf sh_ob = obuf_of(sh, sizeof sh), fl_ob = obuf_of(fl, sizeof fl);
  sdrv_flight_out fo = {&sh_ob, &fl_ob};
  transcript      tr;
  usz             hrr_len, n1, n2;
  sdrv_hrr_fixture_init(&f);
  hrr_len = sdrv_hrr_round1(&s, &f, hrr);
  n2      = sdrv_hrr_ch2(&f, sdrv_hrr_cookie_of(hrr, hrr_len), ch2);
  CHECK(sdrv_recv_client_hello(&s, ch2, n2) == 1);
  n1 = sdrv_hrr_build_ch(ch1, sizeof ch1, f.cli_pub, f.srv_random);
  sdrv_hrr_drop_x25519(ch1);
  wired_sha256(ch1, n1, h);
  CHECK(hrr_message_hash(h, 32, mh, sizeof mh) == 36);
  transcript_init(&tr);
  transcript_add(&tr, mh, 36);
  transcript_add(&tr, hrr, hrr_len);
  transcript_add(&tr, ch2, n2);
  transcript_hash(&tr, h);
  transcript_hash(&s.tr, got);
  CHECK(ct_diff32(h, got) == 0);
  CHECK(sdrv_build_server_flight(&s, rnd, &fo) == 1);
}

/* RFC 8446 4.2.2: two HRRs carry independent random cookies. */
static void test_sdrv_hrr_cookie_random(void) {
  sdrv_hrr_fixture f;
  sdrv             s1, s2;
  u8               h1[256], h2[256];
  usz              n1, n2;
  sdrv_hrr_fixture_init(&f);
  n1 = sdrv_hrr_round1(&s1, &f, h1);
  n2 = sdrv_hrr_round1(&s2, &f, h2);
  CHECK(ct_diff16(sdrv_hrr_cookie_of(h1, n1), sdrv_hrr_cookie_of(h2, n2)) != 0);
}

/* RFC 8446 4.2.2 / 4.1.4: a ClientHello2 with a cookie other than the one
 * the HRR sent (one bit flipped) is illegal_parameter. */
static void test_sdrv_hrr_cookie_tampered_rejected(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               ch2[512], hrr[256], ck[16];
  usz              hrr_len, n2;
  sdrv_hrr_fixture_init(&f);
  hrr_len = sdrv_hrr_round1(&s, &f, hrr);
  bytes_memcpy(ck, sdrv_hrr_cookie_of(hrr, hrr_len), 16);
  ck[15] ^= 0x01;
  n2 = sdrv_hrr_ch2(&f, ck, ch2);
  CHECK(sdrv_recv_client_hello(&s, ch2, n2) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(47));
}

/* RFC 9846 4.3: ClientHello2 echoing the HRR's cookie with one byte left
 * over inside the extension (extension_data 19 bytes, cookie length still
 * 16) is decode_error, not a cookie mismatch. */
static void test_sdrv_hrr_cookie_trailing_is_decode_error(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               ch2[512], hrr[256];
  usz              hrr_len, n2, start, end;
  sdrv_hrr_fixture_init(&f);
  hrr_len = sdrv_hrr_round1(&s, &f, hrr);
  n2      = sdrv_hrr_ch2(&f, sdrv_hrr_cookie_of(hrr, hrr_len), ch2);
  CHECK(sdrv_ch_exts_of(ch2, n2, &start, &end) == 1);
  CHECK(ch2[n2 - 22] == 0x00 && ch2[n2 - 22 + 1] == 0x2c);
  ch2[n2]          = 0x00;
  ch2[n2 - 22 + 3] = 19;
  be_put_be16(ch2 + 4 + start - 2, (u16)(end - start + 1));
  hs_finish(ch2, n2 + 1);
  CHECK(sdrv_recv_client_hello(&s, ch2, n2 + 1) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(50));
}

/* RFC 8446 4.2.2: the client MUST echo the HRR's cookie -- a ClientHello2
 * without one is illegal_parameter. */
static void test_sdrv_hrr_cookie_missing_rejected(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               ch2[512], hrr[256];
  usz              n2;
  sdrv_hrr_fixture_init(&f);
  sdrv_hrr_round1(&s, &f, hrr);
  n2 = sdrv_hrr_ch2(&f, 0, ch2);
  CHECK(sdrv_recv_client_hello(&s, ch2, n2) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(47));
}

/* RFC 8446 4.2.2: clients MUST NOT send a cookie in an initial
 * ClientHello; with no HRR of ours on this connection there is no state it
 * could validate against, so it is illegal_parameter, never ignored. */
static void test_sdrv_hrr_cookie_without_hrr_rejected(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               ch[512], ck[16] = {1};
  usz              n;
  sdrv_hrr_fixture_init(&f);
  n = sdrv_hrr_ch2(&f, ck, ch);
  sdrv_hrr_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, n) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(47));
}

/* #319, a third-party client resuming after an HRR (ngtcp2_hrrpsk_golden.h):
 * the captured ClientHello1 arms the HRR; the HRR rebuilt here is the wire
 * one but for its random cookie, so the captured cookie is adopted and the
 * transcript reset to message_hash(ClientHello1) || that HRR (RFC 8446
 * 4.4.1), as sdrv_build_hrr does with its own. */
static void sdrv_hrr_ngtcp2_round1(sdrv* s) {
  u8         srv_priv[32], srv_pub[32], cert_priv[32], hrr[256];
  u8         mh[4 + TLS_HASH_MAX];
  wired_obuf hob = obuf_of(hrr, sizeof(hrr));
  usz        n   = sizeof nghrrpsk_hrr, mh_len;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0,
                        0,        0,       0,         nghrrpsk_ticket_key};
    sdrv_init(s, &din);
  }
  sdrv_set_ticket_now(s, NGHRRPSK_NOW_SECS);
  CHECK(sdrv_recv_client_hello(s, nghrrpsk_ch1, sizeof nghrrpsk_ch1) == 1);
  CHECK(sdrv_hrr_pending(s) == 1);
  CHECK(sdrv_build_hrr(s, &hob) == 1);
  CHECK(hob.len == n);
  CHECK(ct_diffn(hrr, nghrrpsk_hrr, n - SDRV_HRR_COOKIE_LEN) == 0);
  bytes_memcpy(
      s->hrr_cookie, nghrrpsk_hrr + n - SDRV_HRR_COOKIE_LEN,
      SDRV_HRR_COOKIE_LEN);
  /* sdrv_hrr_reset_transcript redone over the captured HRR (production path:
   * test_sdrv_psk_binder_after_hrr_accepted) */
  mh_len = hrr_message_hash(
      s->ch1_hash, tls_hash_of(s->cipher_suite)->len, mh, sizeof mh);
  transcript_init(&s->tr);
  transcript_add(&s->tr, mh, mh_len);
  transcript_add(&s->tr, nghrrpsk_hrr, n);
}

/* RFC 8446 4.2.11.2: wolfSSL's ClientHello2 binder, over message_hash(CH1)
 * || HRR || Truncate(CH2), verifies and the PSK is selected. RFC 8446 4.2.9:
 * it lists psk_ke and psk_dhe_ke; the server resumes with psk_dhe_ke. */
static void test_sdrv_hrr_ngtcp2_psk_resumes(void) {
  sdrv s;
  sdrv_hrr_ngtcp2_round1(&s);
  CHECK(sdrv_recv_client_hello(&s, nghrrpsk_ch2, sizeof nghrrpsk_ch2) == 1);
  CHECK(s.psk_accepted == 1);
  CHECK(s.psk_dhe_ke == 1);
}

/* The same ClientHello2 with its binder's last byte (the message's last
 * byte: pre_shared_key is the last extension) flipped: decrypt_error. */
static void test_sdrv_hrr_ngtcp2_bad_binder_rejected(void) {
  sdrv s;
  u8   ch2[sizeof nghrrpsk_ch2];
  bytes_memcpy(ch2, nghrrpsk_ch2, sizeof ch2);
  ch2[sizeof ch2 - 1] ^= 1;
  sdrv_hrr_ngtcp2_round1(&s);
  CHECK(sdrv_recv_client_hello(&s, ch2, sizeof ch2) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(51));
}

/* RFC 9846 4.2.2: a legacy_version other than 0x0303 in ClientHello2 of the
 * pinned ngtcp2 HRR exchange aborts with protocol_version (alert 70). */
static void test_sdrv_hrr_ch2_legacy_version_rejected(void) {
  sdrv s;
  u8   ch2[sizeof nghrrpsk_ch2];
  bytes_memcpy(ch2, nghrrpsk_ch2, sizeof ch2);
  ch2[4] = 0x03;
  ch2[5] = 0x01;
  sdrv_hrr_ngtcp2_round1(&s);
  CHECK(sdrv_recv_client_hello(&s, ch2, sizeof ch2) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(70));
}

/* RFC 9846 4.2.2: every pinned real-peer ClientHello (ngtcp2 HRR pair,
 * RFC 8448, ngtcp2 AES-256, picoquic) carries legacy_version 0x0303. */
static void test_sdrv_hrr_real_ch_legacy_version_ok(void) {
  CHECK(legacy_ch_version_ok(nghrrpsk_ch1, sizeof nghrrpsk_ch1) == 1);
  CHECK(legacy_ch_version_ok(nghrrpsk_ch2, sizeof nghrrpsk_ch2) == 1);
  CHECK(legacy_ch_version_ok(r8448_ch, sizeof r8448_ch) == 1);
  CHECK(legacy_ch_version_ok(ngtcp2_aes256_ch, sizeof ngtcp2_aes256_ch) == 1);
  CHECK(
      legacy_ch_version_ok(sdrv_hrr_picoquic_ch, sizeof sdrv_hrr_picoquic_ch) ==
      1);
}

/* The supported_groups and key_share extension_data of ch both decode
 * with no repeated group (RFC 9846 4.3.7 / 4.3.8), and every extension
 * shape this server reads decodes (RFC 9846 4.3) -- ALPN included in all
 * but RFC 8448's ClientHello, which carries none. */
static int sdrv_hrr_groups_unique_in(const u8* ch, usz n) {
  static sdrv s; /* written only on a rejection */
  wired_span  g, k;
  CHECK(sdrv_ch_require_ext_shapes(&s, ch, n) == 1);
  CHECK(sdrv_find_client_ext(ch, n, EXT_SUPPORTED_GROUPS, &g));
  CHECK(sdrv_find_client_ext(ch, n, EXT_KEY_SHARE, &k));
  return chguard_groups_unique(wired_span_of(g.p + 4, g.n - 4)) &&
         chguard_share_groups_unique(wired_span_of(k.p + 4, k.n - 4));
}

/* RFC 9846 4.3.7 / 4.3.8: no pinned real-peer ClientHello (ngtcp2 HRR
 * pair, picoquic, ngtcp2 AES-256, RFC 8448) repeats a group, and ngtcp2's
 * first implemented group is x25519. */
static void test_sdrv_hrr_real_ch_groups_unique(void) {
  wired_span g;
  CHECK(sdrv_hrr_groups_unique_in(nghrrpsk_ch1, sizeof nghrrpsk_ch1));
  CHECK(sdrv_hrr_groups_unique_in(nghrrpsk_ch2, sizeof nghrrpsk_ch2));
  CHECK(sdrv_hrr_groups_unique_in(
      sdrv_hrr_picoquic_ch, sizeof sdrv_hrr_picoquic_ch));
  CHECK(sdrv_hrr_groups_unique_in(ngtcp2_aes256_ch, sizeof ngtcp2_aes256_ch));
  CHECK(sdrv_hrr_groups_unique_in(r8448_ch, sizeof r8448_ch));
  CHECK(sdrv_find_client_ext(
      ngtcp2_aes256_ch, sizeof ngtcp2_aes256_ch, EXT_SUPPORTED_GROUPS, &g));
  CHECK(tls_ext_groups_pick(g.p, g.n) == GROUP_X25519);
}

/* RFC 9846 4.3.8: ClientHello1 lists [secp256r1, x25519] and carries only
 * an x25519 share, so the server answers with a secp256r1 HRR. */
static void sdrv_hrr_p256_round1(sdrv* s, const sdrv_hrr_fixture* f) {
  u8         ch1[512], hrr[256];
  wired_obuf hob = obuf_of(hrr, sizeof hrr);
  usz        n = sdrv_hrr_build_ch(ch1, sizeof ch1, f->cli_pub, f->srv_random);
  n            = test_ch_two_groups(ch1, n, GROUP_SECP256R1, GROUP_X25519);
  sdrv_hrr_init_any(s);
  CHECK(sdrv_recv_client_hello(s, ch1, n) == 1);
  CHECK(sdrv_hrr_pending(s) == 1);
  CHECK(sdrv_build_hrr(s, &hob) == 1);
}

/* RFC 9846 4.2.2: ClientHello2 answering the secp256r1 HRR with a valid
 * secp256r1 share (same groups, cookie echoed) is accepted, and the server
 * answers with its own secp256r1 share. */
static void test_sdrv_hrr_p256_retry_accepted(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               cli_priv[32], cli_pub[65], ch2[512];
  wired_obuf       ob = obuf_of(ch2, sizeof ch2);
  usz              n;
  sdrv_hrr_fixture_init(&f);
  sdrv_hrr_p256_round1(&s, &f);
  CHECK(p256_keygen(cli_priv));
  CHECK(p256_pubkey_encode(cli_pub, cli_priv));
  CHECK(tls_client_hello_group(
      &(clienthello_group_in){
          f.srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0),
          GROUP_SECP256R1, 65},
      &ob));
  n = test_ch_two_groups(ch2, ob.len, GROUP_SECP256R1, GROUP_X25519);
  n = test_ch_add_cookie(ch2, n, sizeof ch2, s.hrr_cookie);
  CHECK(sdrv_recv_client_hello(&s, ch2, n) == 1);
  CHECK(sdrv_hrr_pending(&s) == 0);
  CHECK(s.group == GROUP_SECP256R1);
  CHECK(s.server_pub[0] == 0x04);
}

/* RFC 9846 4.2.2 / 4.3.8: ClientHello2 must carry a share for the HRR's
 * selected_group; one that answers the secp256r1 HRR with only an x25519
 * share again is illegal_parameter. */
static void test_sdrv_hrr_retry_wrong_group_rejected(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               ch2[512];
  usz              n;
  sdrv_hrr_fixture_init(&f);
  sdrv_hrr_p256_round1(&s, &f);
  n = sdrv_hrr_build_ch(ch2, sizeof ch2, f.cli_pub, f.srv_random);
  n = test_ch_two_groups(ch2, n, GROUP_SECP256R1, GROUP_X25519);
  n = test_ch_add_cookie(ch2, n, sizeof ch2, s.hrr_cookie);
  CHECK(sdrv_recv_client_hello(&s, ch2, n) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(47));
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* RFC 9846 4.3.8.2: ClientHello2 answering the secp256r1 HRR with an
 * off-curve secp256r1 share (y's low bit flipped) is illegal_parameter. */
static void test_sdrv_hrr_retry_off_curve_rejected(void) {
  sdrv_hrr_fixture f;
  sdrv             s;
  u8               cli_priv[32], cli_pub[65], ch2[512];
  wired_obuf       ob = obuf_of(ch2, sizeof ch2);
  usz              n;
  sdrv_hrr_fixture_init(&f);
  sdrv_hrr_p256_round1(&s, &f);
  CHECK(p256_keygen(cli_priv));
  CHECK(p256_pubkey_encode(cli_pub, cli_priv));
  cli_pub[64] ^= 1;
  CHECK(tls_client_hello_group(
      &(clienthello_group_in){
          f.srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0),
          GROUP_SECP256R1, 65},
      &ob));
  n = test_ch_two_groups(ch2, ob.len, GROUP_SECP256R1, GROUP_X25519);
  n = test_ch_add_cookie(ch2, n, sizeof ch2, s.hrr_cookie);
  CHECK(sdrv_recv_client_hello(&s, ch2, n) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(47));
  CHECK(sdrv_hrr_pending(&s) == 0);
}

void test_sdrv_hrr(void) {
  test_sdrv_hrr_p256_retry_accepted();
  test_sdrv_hrr_retry_wrong_group_rejected();
  test_sdrv_hrr_retry_off_curve_rejected();
  test_sdrv_hrr_real_ch_groups_unique();
  test_sdrv_hrr_ch2_legacy_version_rejected();
  test_sdrv_hrr_real_ch_legacy_version_ok();
  test_sdrv_hrr_ngtcp2_psk_resumes();
  test_sdrv_hrr_ngtcp2_bad_binder_rejected();
  test_sdrv_hrr_normal_ch_no_hrr_pending();
  test_sdrv_hrr_no_x25519_triggers_hrr();
  test_sdrv_hrr_second_ch_same_cipher_accepted();
  test_sdrv_hrr_second_ch_diff_cipher_rejected();
  test_sdrv_hrr_transcript_uses_message_hash();
  test_sdrv_hrr_message_hash_sha384();
  test_sdrv_hrr_second_ch_still_no_share_rejected();
  test_sdrv_hrr_picoquic_client_hello_arms_hrr();
  test_sdrv_hrr_echoes_negotiated_cipher();
  test_sdrv_hrr_p256_only_ch_accepted();
  test_sdrv_hrr_p256_off_curve_share_refused();
  test_sdrv_hrr_x25519_low_order_share_fails_flight();
  test_sdrv_hrr_cookie_round_trip();
  test_sdrv_hrr_cookie_random();
  test_sdrv_hrr_cookie_tampered_rejected();
  test_sdrv_hrr_cookie_trailing_is_decode_error();
  test_sdrv_hrr_cookie_missing_rejected();
  test_sdrv_hrr_cookie_without_hrr_rejected();
}
