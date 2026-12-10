#include "app/http3/server/certreload/certreload.h"

#include "common/bytes/util/ct.h"
#include "crypto/pki/encoding/pem/pem.h"
#include "eckey_golden.h"
#include "realchain_golden.h"
#include "rsachain_golden.h"
#include "test.h"

/* @file
 * wired_certreload_load reads a cert.pem/key.pem pair from disk and points a
 * wired_srvboot_id at the decoded chain/key. PEM texts here are the same
 * golden DER as pem_test.c/eckey_test.c (realchain_golden.h/eckey_golden.h),
 * base64-encoded offline and written to build/ so the test drives the real
 * wired_fio_read path, not an in-memory shortcut. */

#include "test_sys.h"
#define CRT_AT_FDCWD (-100)

static const char crt_cert_path[]      = "build/certreload_cert_test.pem";
static const char crt_key_path[]       = "build/certreload_key_test.pem";
static const char crt_cert_2_path[]    = "build/certreload_cert2_test.pem";
static const char crt_bad_key_path[]   = "build/certreload_badkey_test.pem";
static const char crt_range_key_path[] = "build/certreload_rangekey_test.pem";

/* PEM_LEAF/PEM_INT match pem_test.c's realchain golden encoding. */
#define CRT_PEM_LEAF                                                   \
  "-----BEGIN CERTIFICATE-----\n"                                      \
  "MIIBhjCCASygAwIBAgIBAzAKBggqhkjOPQQDAjAZMRcwFQYDVQQDDA53aXJlZC10\n" \
  "ZXN0LWludDAeFw0yNjA3MDIwMzAwMTZaFw00NjA2MjcwMzAwMTZaMBYxFDASBgNV\n" \
  "BAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaiCgdwIw\n" \
  "Wr9ZW+r2+wkv3gHqRx1516+pZtZ2nXbJzBfS1WrY6Qr1eRcyEpp1qqriguUUDLnG\n" \
  "zj9dEaGlOqA6maNoMGYwFgYDVR0RBA8wDYILZXhhbXBsZS5jb20wDAYDVR0TAQH/\n" \
  "BAIwADAdBgNVHQ4EFgQUtWK5IGsF72wY/FzDIVPcGRDA98gwHwYDVR0jBBgwFoAU\n" \
  "p0+jTTg9jyM2ABMsb5MvCggSYMEwCgYIKoZIzj0EAwIDSAAwRQIgf1pfoFLUW1fX\n" \
  "qkXST1CxjIT2zWkxf1SM922UProdj70CIQCfQ3MEJPxSIUHt3H/58fEK/cMZ+Pc9\n" \
  "iAVZ8V5X3ScnOQ==\n"                                                 \
  "-----END CERTIFICATE-----\n"

#define CRT_PEM_INT                                                    \
  "-----BEGIN CERTIFICATE-----\n"                                      \
  "MIIBdzCCAR6gAwIBAgIBAjAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA93aXJlZC10\n" \
  "ZXN0LXJvb3QwHhcNMjYwNzAyMDMwMDE2WhcNNDYwNjI3MDMwMDE2WjAZMRcwFQYD\n" \
  "VQQDDA53aXJlZC10ZXN0LWludDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABC1J\n" \
  "0leUEgGKpCaqETBMS7/jEtGz3h07ULroddx9K01Eo3iYTczzymEeUb2p9BqfiJbD\n" \
  "V4BcNUif1tod9WoSs/OjVjBUMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYE\n" \
  "FKdPo004PY8jNgATLG+TLwoIEmDBMB8GA1UdIwQYMBaAFHCRX98rWyiLz2Px3RbW\n" \
  "uUS6+cYDMAoGCCqGSM49BAMCA0cAMEQCIHx8A839xXe77noLiDh1iPzEFuDftwEt\n" \
  "1bEFTVlBPJ5KAiBmLezPmHFQVmTof4p/fF61tCsXAb9CHpQxFpB4zqkW7Q==\n"     \
  "-----END CERTIFICATE-----\n"

/* SEC1 DER (RFC 5915 3) of realchain_leaf_priv with the leaf's public
 * key, base64-encoded offline; `openssl ec -check` reports it valid. A test
 * key, not a secret (hence the secret-scanner allow marker). */
#define CRT_PEM_KEY                                                    \
  "-----BEGIN EC PRIVATE KEY-----\n" /* gitleaks:allow */              \
  "MHcCAQEEIK6+YKwCMahgBt8YKwlGpxQOScZ4RtrTlgJeyIayx+UBoAoGCCqGSM49\n" \
  "AwEHoUQDQgAEaiCgdwIwWr9ZW+r2+wkv3gHqRx1516+pZtZ2nXbJzBfS1WrY6Qr1\n" \
  "eRcyEpp1qqriguUUDLnGzj9dEaGlOqA6mQ==\n"                             \
  "-----END EC PRIVATE KEY-----\n"

/* base64 of eckey_sec1_der (eckey_golden.h), computed offline: a valid
 * P-256 key that is not the realchain leaf's. */
#define CRT_PEM_OTHER_KEY                                              \
  "-----BEGIN EC PRIVATE KEY-----\n"                                   \
  "MHcCAQEEIGEwVXfogbUsrnfdXV/ibLZWhMGAQXbeSwuof7yWDf8PoAoGCCqGSM49\n" \
  "AwEHoUQDQgAExXHoorugQyGhZofbmSFiyMSC0ZMgR5KTsql7o85ozCdi8WXaIs9s\n" \
  "Jqr6SCDjgvw9xPMUV3UEDxCsEZbkEZpW/A==\n"                             \
  "-----END EC PRIVATE KEY-----\n"

/* base64 of eckey_sec1_der with the scalar (bytes 7..38) replaced by the
 * P-256 order n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2
 * FC632551, computed offline -- a scalar == n is outside [1, n-1]
 * (FIPS 186-5 6.4.1). Not a secret: the scalar is the public order n,
 * hence the secret-scanner allow marker on the BEGIN line. */
#define CRT_PEM_RANGE_KEY                                              \
  "-----BEGIN EC PRIVATE KEY-----\n" /* gitleaks:allow */              \
  "MHcCAQEEIP////8AAAAA//////////+85vqtpxeehPO5ysL8YyVRoAoGCCqGSM49\n" \
  "AwEHoUQDQgAExXHoorugQyGhZofbmSFiyMSC0ZMgR5KTsql7o85ozCdi8WXaIs9s\n" \
  "Jqr6SCDjgvw9xPMUV3UEDxCsEZbkEZpW/A==\n"                             \
  "-----END EC PRIVATE KEY-----\n"

/* openssl ecparam -genkey prepends this parameters block (the prime256v1
 * OID) before the EC PRIVATE KEY block; a loader that decodes the first PEM
 * block as the key chokes on it (quic-interop-runner's certs.sh emits keys
 * in exactly this shape). */
#define CRT_PEM_EC_PARAMS           \
  "-----BEGIN EC PARAMETERS-----\n" \
  "BggqhkjOPQMBBw==\n"              \
  "-----END EC PARAMETERS-----\n"

static const char crt_cert_pem[]  = CRT_PEM_LEAF;
static const char crt_cert2_pem[] = CRT_PEM_LEAF CRT_PEM_INT;
static const char                                crt_key_pem[] = CRT_PEM_KEY;
static const char crt_key_params_pem[] = CRT_PEM_EC_PARAMS CRT_PEM_KEY;
static const char                                          crt_bad_key_pem[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "Zm9v\n"
    "-----END EC PRIVATE KEY-----\n";
static const char crt_range_key_pem[] = CRT_PEM_RANGE_KEY;
static const char crt_other_key_pem[] = CRT_PEM_OTHER_KEY;

static void crt_write(const char* path, const char* text, usz n) {
  syscall3(TEST_SYS_unlinkat, CRT_AT_FDCWD, path, 0);
  wired_fio_append(path, wired_span_of((const u8*)text, n));
}

static void crt_unlink(const char* path) {
  syscall3(TEST_SYS_unlinkat, CRT_AT_FDCWD, path, 0);
}

/* BASELINE: a valid single-cert chain + valid key loads successfully and
 * points id at exactly one chain entry matching the golden leaf DER. */
static void test_certreload_loads_single_cert(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 1);
  CHECK(id.chain_count == 1);
  CHECK(id.chain[0].n == sizeof(realchain_leaf_der));
  CHECK(id.cert_seed == store.priv);
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
}

/* FULLCHAIN: a 2-certificate cert.pem yields chain_count == 2, leaf first. */
static void test_certreload_loads_two_cert_chain(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(crt_cert_2_path, crt_cert2_pem, sizeof(crt_cert2_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_2_path, crt_key_path, &store, &id) == 1);
  CHECK(id.chain_count == 2);
  CHECK(id.chain[0].n == sizeof(realchain_leaf_der));
  CHECK(id.chain[1].n == sizeof(realchain_int_der));
  crt_unlink(crt_cert_2_path);
  crt_unlink(crt_key_path);
}

/* AMPLIFICATIONLIMIT CHAIN: quic-interop-runner's amplificationlimit case
 * deliberately serves a 9-certificate chain (13594 bytes of PEM text) to
 * inflate the server's Handshake flight for its RFC 9000 8.1
 * anti-amplification check. certreload doesn't validate chain contents
 * (that's the TLS/PKI layer's job), so 9 copies of the same valid leaf DER
 * exercises the same boundary: WIRED_CERTRELOAD_CHAIN_MAX(10) must accept
 * 9 entries, and the 16KB cert_pem/chain_der buffers must hold the text. */
#define CRT_PEM_NINE                                               \
  CRT_PEM_LEAF CRT_PEM_LEAF CRT_PEM_LEAF CRT_PEM_LEAF CRT_PEM_LEAF \
      CRT_PEM_LEAF CRT_PEM_LEAF CRT_PEM_LEAF CRT_PEM_LEAF
static const char crt_cert_nine_pem[]  = CRT_PEM_NINE;
static const char crt_cert_nine_path[] = "build/certreload_cert9_test.pem";

static void test_certreload_loads_nine_cert_chain(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  usz                    i;
  crt_write(
      crt_cert_nine_path, crt_cert_nine_pem, sizeof(crt_cert_nine_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(
      wired_certreload_load(crt_cert_nine_path, crt_key_path, &store, &id) ==
      1);
  CHECK(id.chain_count == 9);
  for (i = 0; i < 9; i++) {
    CHECK(id.chain[i].n == sizeof(realchain_leaf_der));
  }
  crt_unlink(crt_cert_nine_path);
  crt_unlink(crt_key_path);
}

/* CAP AT MAX: an 11-certificate cert.pem (past WIRED_CERTRELOAD_CHAIN_MAX)
 * loads only the first 10, via certreload_next_cert's n < MAX guard. */
#define CRT_PEM_ELEVEN CRT_PEM_NINE CRT_PEM_LEAF CRT_PEM_LEAF
static const char crt_cert_eleven_pem[]  = CRT_PEM_ELEVEN;
static const char crt_cert_eleven_path[] = "build/certreload_cert11_test.pem";

static void test_certreload_load_chain_caps_at_max(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(
      crt_cert_eleven_path, crt_cert_eleven_pem,
      sizeof(crt_cert_eleven_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(
      wired_certreload_load(crt_cert_eleven_path, crt_key_path, &store, &id) ==
      1);
  CHECK(id.chain_count == WIRED_CERTRELOAD_CHAIN_MAX);
  crt_unlink(crt_cert_eleven_path);
  crt_unlink(crt_key_path);
}

/* MISSING CERT FILE: a nonexistent cert path fails and leaves id untouched.
 */
static void test_certreload_missing_cert_file_fails(void) {
  wired_certreload_store store;
  wired_srvboot_id       id   = {0};
  const u8*              seed = (const u8*)0x1;
  id.cert_seed                = seed;
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(
      wired_certreload_load(
          "build/no_such_cert.pem", crt_key_path, &store, &id) == 0);
  CHECK(id.chain_count == 0);
  CHECK(id.cert_seed == seed);
  crt_unlink(crt_key_path);
}

/* EC PARAMETERS PREFIX: a key.pem whose first PEM block is openssl ecparam's
 * EC PARAMETERS (with the EC PRIVATE KEY block after it) still loads -- the
 * loader must skip non-key blocks instead of decoding the first block as the
 * key. */
static void test_certreload_key_with_ec_params_prefix(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_key_params_pem, sizeof(crt_key_params_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 1);
  CHECK(id.chain_count == 1);
  CHECK(id.cert_seed == store.priv);
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
}

/* MALFORMED KEY: a key.pem whose DER is not a valid P-256 key fails. */
static void test_certreload_malformed_key_fails(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_bad_key_path, crt_bad_key_pem, sizeof(crt_bad_key_pem) - 1);
  CHECK(
      wired_certreload_load(crt_cert_path, crt_bad_key_path, &store, &id) == 0);
  crt_unlink(crt_cert_path);
  crt_unlink(crt_bad_key_path);
}

/* NO-OP: cert_path unset (NULL) leaves id/store untouched. */
static void test_certreload_or_selfsigned_noop_on_null(void) {
  wired_certreload_store store;
  wired_srvboot_id       id   = {0};
  const u8*              seed = (const u8*)0x1;
  id.cert_seed                = seed;
  wired_certreload_load_or_selfsigned(0, crt_key_path, &store, &id);
  CHECK(id.chain_count == 0);
  CHECK(id.cert_seed == seed);
}

/* NO-OP: cert_path unset (empty string) leaves id/store untouched. */
static void test_certreload_or_selfsigned_noop_on_empty(void) {
  wired_certreload_store store;
  wired_srvboot_id       id   = {0};
  const u8*              seed = (const u8*)0x1;
  id.cert_seed                = seed;
  wired_certreload_load_or_selfsigned("", crt_key_path, &store, &id);
  CHECK(id.chain_count == 0);
  CHECK(id.cert_seed == seed);
}

/* LOADS: a valid cert_path/key_path pair updates id's chain via the same
 * decode path as wired_certreload_load. */
static void test_certreload_or_selfsigned_loads(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  wired_certreload_load_or_selfsigned(crt_cert_path, crt_key_path, &store, &id);
  CHECK(id.chain_count == 1);
  CHECK(id.chain[0].n == sizeof(realchain_leaf_der));
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
}

/* ATOMIC RELOAD: a reload whose cert.pem decodes but whose key.pem does
 * not leaves the live store and id exactly as they were -- never the new
 * chain beside the old key (a server would then present a certificate it
 * cannot sign for). */
static void test_certreload_failed_reload_keeps_store(void) {
  static wired_certreload_store store, before;
  wired_srvboot_id              id = {0}, id_before;
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  crt_write(crt_cert_2_path, crt_cert2_pem, sizeof(crt_cert2_pem) - 1);
  crt_write(crt_bad_key_path, crt_bad_key_pem, sizeof(crt_bad_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 1);
  bytes_memcpy(&before, &store, sizeof store);
  id_before = id;
  CHECK(
      wired_certreload_load(crt_cert_2_path, crt_bad_key_path, &store, &id) ==
      0);
  CHECK(ct_diffn((const u8*)&store, (const u8*)&before, sizeof store) == 0);
  CHECK(id.chain_count == id_before.chain_count);
  CHECK(id.chain == id_before.chain && id.cert_seed == id_before.cert_seed);
  /* and a good reload afterward still lands whole, views into store */
  CHECK(wired_certreload_load(crt_cert_2_path, crt_key_path, &store, &id) == 1);
  CHECK(id.chain_count == 2 && id.chain == store.chain);
  CHECK(id.chain[1].p == store.chain_der + id.chain[0].n);
  CHECK(id.chain[1].n == sizeof(realchain_int_der));
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
  crt_unlink(crt_cert_2_path);
  crt_unlink(crt_bad_key_path);
}

/* OUT-OF-RANGE KEY: a key.pem whose scalar is the P-256 order n decodes as
 * DER but fails the FIPS 186-5 6.4.1 range check, so the reload is refused
 * and the live store/id stay exactly as they were (same shape as
 * test_certreload_failed_reload_keeps_store). */
static void test_certreload_out_of_range_key_keeps_store(void) {
  static wired_certreload_store store, before;
  wired_srvboot_id              id = {0}, id_before;
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  crt_write(crt_cert_2_path, crt_cert2_pem, sizeof(crt_cert2_pem) - 1);
  crt_write(
      crt_range_key_path, crt_range_key_pem, sizeof(crt_range_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 1);
  bytes_memcpy(&before, &store, sizeof store);
  id_before = id;
  CHECK(
      wired_certreload_load(crt_cert_2_path, crt_range_key_path, &store, &id) ==
      0);
  CHECK(ct_diffn((const u8*)&store, (const u8*)&before, sizeof store) == 0);
  CHECK(id.chain_count == id_before.chain_count);
  CHECK(id.chain == id_before.chain && id.cert_seed == id_before.cert_seed);
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
  crt_unlink(crt_cert_2_path);
  crt_unlink(crt_range_key_path);
}

/* base64 of rsachain_rleaf256_der (rsachain_golden.h) with the last
 * sha256WithRSAEncryption OID byte at 28 and 331 set to 0x05
 * (sha1WithRSAEncryption), computed offline. */
#define CRT_PEM_SHA1_LEAF                                              \
  "-----BEGIN CERTIFICATE-----\n"                                      \
  "MIICTzCCATegAwIBAgIBCzANBgkqhkiG9w0BAQUFADAZMRcwFQYDVQQDDA53aXJl\n" \
  "ZC1yc2Etcm9vdDAeFw0yNjA3MDIwMzMyMzJaFw00NjA2MjcwMzMyMzJaMBoxGDAW\n" \
  "BgNVBAMMD3JzYS5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\n" \
  "BJqB62t95SqPokYzI7TClb9FJKIf0+xTPIgbtXlz1If8U8v0Lyk6B54R0s6jhTPk\n" \
  "a16D2fXuGS42P/KdO/VY6bOjbDBqMBoGA1UdEQQTMBGCD3JzYS5leGFtcGxlLmNv\n" \
  "bTAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBR7KTRHklVM+Il8XnWjHJs5p/Ni+DAf\n" \
  "BgNVHSMEGDAWgBRtB28g1oaZltkUbUhIRo0xUssNVDANBgkqhkiG9w0BAQUFAAOC\n" \
  "AQEAL3o1kZFMlaYZH7J2aVEJoIpDrONxfCwjTLGO6akL0LaP2hMn0Rm4vlBOFTm7\n" \
  "ETyN4FuTTrRCo0T6Jm6l37MeYhY5wq08PbHszHQp7N4A+ih0ta9pq6flurpQdaM2\n" \
  "VxLuiMjShjoDC2leL8c6yyJoeenFHU6oiqLueozzoJ4mk5o7nfiBdy2Opbt8PmFI\n" \
  "G4JX+ntNWeXQMq+c9QCP77SyfKjgalvh6yemRSrQX7de1izVkMnMmu9Mtn/h0UmY\n" \
  "TUaYDqlH7wWhf+kdTMbiiWf4EM7StnG9+FyQ3pQn141g5IMio4vDouJHuK3dX4l1\n" \
  "XcYE9mtVxcivJnTqbPfEPPStWg==\n"                                     \
  "-----END CERTIFICATE-----\n"
static const char crt_sha1_pem[]  = CRT_PEM_SHA1_LEAF;
static const char crt_sha1_path[] = "build/certreload_sha1_test.pem";

/* The PEM above decodes to exactly the patched fixture. */
static void crt_sha1_pem_is_patched_leaf(void) {
  u8         der[sizeof rsachain_rleaf256_der];
  u8         want[sizeof rsachain_rleaf256_der];
  wired_obuf out = obuf_of(der, sizeof der);
  wired_span label;
  usz        at = 0;
  bytes_memcpy(want, rsachain_rleaf256_der, sizeof want);
  want[28]  = 0x05;
  want[331] = 0x05;
  CHECK(
      wired_pem_next(
          wired_span_of((const u8*)crt_sha1_pem, sizeof crt_sha1_pem - 1), &at,
          &label, &out) == 1);
  CHECK(out.len == sizeof want && ct_diffn(der, want, sizeof want) == 0);
}

/* RFC 9846 4.5.1.2: a reload whose chain is signed with SHA-1 is refused
 * and leaves the live store and id exactly as they were. */
static void test_certreload_sha1_chain_keeps_store(void) {
  static wired_certreload_store store, before;
  wired_srvboot_id              id = {0}, id_before;
  crt_sha1_pem_is_patched_leaf();
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  crt_write(crt_sha1_path, crt_sha1_pem, sizeof(crt_sha1_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 1);
  bytes_memcpy(&before, &store, sizeof store);
  id_before = id;
  CHECK(wired_certreload_load(crt_sha1_path, crt_key_path, &store, &id) == 0);
  CHECK(ct_diffn((const u8*)&store, (const u8*)&before, sizeof store) == 0);
  CHECK(id.chain_count == id_before.chain_count);
  CHECK(id.chain == id_before.chain && id.cert_seed == id_before.cert_seed);
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
  crt_unlink(crt_sha1_path);
}

/* RFC 9846 4.4.3: a key.pem that is a valid P-256 key but not the leaf's
 * (the server could never sign CertificateVerify for that leaf) is
 * refused, leaving id untouched; the leaf's own key loads. */
static void test_certreload_mismatched_key_fails(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_other_key_pem, sizeof(crt_other_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 0);
  CHECK(id.chain_count == 0 && id.cert_seed == 0);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 1);
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
}

/* RFC 7468: a cert file with no CERTIFICATE block, or a key file with no
 * private-key block (only a certificate), fails and leaves id untouched. */
static void test_certreload_missing_pem_block_fails(void) {
  wired_certreload_store store;
  wired_srvboot_id       id = {0};
  crt_write(crt_cert_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 0);
  crt_write(crt_cert_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  crt_write(crt_key_path, crt_cert_pem, sizeof(crt_cert_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 0);
  CHECK(id.chain_count == 0);
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
}

/* RFC 7468 5: a combined cert.pem (certificate, then its private key) loads
 * the certificate alone -- the key block is never taken into the chain the
 * server sends (RFC 9846 4.5.1). */
static void test_certreload_combined_pem_chain_excludes_key(void) {
  static const char both[] = CRT_PEM_LEAF CRT_PEM_KEY;
  wired_certreload_store                  store;
  wired_srvboot_id                        id = {0};
  crt_write(crt_cert_path, both, sizeof(both) - 1);
  crt_write(crt_key_path, crt_key_pem, sizeof(crt_key_pem) - 1);
  CHECK(wired_certreload_load(crt_cert_path, crt_key_path, &store, &id) == 1);
  CHECK(id.chain_count == 1);
  CHECK(id.chain[0].n == sizeof(realchain_leaf_der));
  crt_unlink(crt_cert_path);
  crt_unlink(crt_key_path);
}

void test_certreload(void) {
  test_certreload_missing_pem_block_fails();
  test_certreload_combined_pem_chain_excludes_key();
  test_certreload_loads_single_cert();
  test_certreload_loads_two_cert_chain();
  test_certreload_loads_nine_cert_chain();
  test_certreload_load_chain_caps_at_max();
  test_certreload_key_with_ec_params_prefix();
  test_certreload_missing_cert_file_fails();
  test_certreload_malformed_key_fails();
  test_certreload_or_selfsigned_noop_on_null();
  test_certreload_or_selfsigned_noop_on_empty();
  test_certreload_or_selfsigned_loads();
  test_certreload_failed_reload_keeps_store();
  test_certreload_out_of_range_key_keeps_store();
  test_certreload_sha1_chain_keeps_store();
  test_certreload_mismatched_key_fails();
}
