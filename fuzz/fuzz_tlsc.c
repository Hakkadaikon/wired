/* libFuzzer harness for the TLS 1.3 client over TCP (tlsc, RFC 9846):
 * a client started with the fixed seed 0..63 for nip05.test, trusting
 * the test root of tests/tlsc_openssl_golden.h, takes the input as the
 * server's byte stream, tlsc_room at a time, until its state is final.
 * The record layer, the handshake reassembly and stage table, and on the
 * OpenSSL seeds the chain and CertificateVerify checks all run. Hosted
 * build only -- mirrors tests/run.c's unity-include style, but this file
 * itself may use the standard library since it lives outside src/.
 * Seeds: fuzz/corpus/fuzz_tlsc/ (the OpenSSL server flights). */
#include <stddef.h>
#include <stdint.h>

#include "../tests/tlsc_openssl_golden.h"
#include "common/bytes/iptext/iptext_v4.c"
#include "common/bytes/iptext/iptext_v6.c"
#include "common/bytes/iptext/iptext_v6_list.c"
#include "common/bytes/text/utf8.c"
#include "common/platform/rng/rng.c"
#include "crypto/asymmetric/bignum/bignum.c"
#include "crypto/asymmetric/bignum/modexp.c"
#include "crypto/asymmetric/ecc/ecdsasig/der_int.c"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_carry.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_ed.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_fe.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_field_ge.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_sign.c"
#include "crypto/asymmetric/ecc/ed25519/ed25519_sign_sc.c"
#include "crypto/asymmetric/ecc/p256/ecdsa_verify.c"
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
#include "crypto/asymmetric/ecc/p384/ecdsa_verify.c"
#include "crypto/asymmetric/ecc/p384/p384_field.c"
#include "crypto/asymmetric/ecc/p384/p384_field_cios6.c"
#include "crypto/asymmetric/ecc/p384/p384_field_fe6.c"
#include "crypto/asymmetric/ecc/p384/p384_field_fp384.c"
#include "crypto/asymmetric/ecc/p384/p384_field_mont6.c"
#include "crypto/asymmetric/ecc/p384/p384_field_reduce384.c"
#include "crypto/asymmetric/ecc/p384/p384_field_wide6.c"
#include "crypto/asymmetric/ecc/p384/p384_point.c"
#include "crypto/asymmetric/ecc/p384/p384_point_mul.c"
#include "crypto/asymmetric/ecc/p384/p384_point_p384pt.c"
#include "crypto/asymmetric/ecc/p521/ecdsa_verify.c"
#include "crypto/asymmetric/ecc/p521/p521_field.c"
#include "crypto/asymmetric/ecc/p521/p521_field_fe9.c"
#include "crypto/asymmetric/ecc/p521/p521_field_fp521.c"
#include "crypto/asymmetric/ecc/p521/p521_point.c"
#include "crypto/asymmetric/ecc/p521/p521_point_p521pt.c"
#include "crypto/asymmetric/rsa/mgf1.c"
#include "crypto/asymmetric/rsa/pss.c"
#include "crypto/asymmetric/rsa/rsa_pss_verify.c"
#include "crypto/asymmetric/rsa/rsa_verify.c"
#include "crypto/kdf/hkdf/hkdf.c"
#include "crypto/kdf/hkdf/hkdf_expand.c"
#include "crypto/pki/cert/selfcert/derenc.c"
#include "crypto/pki/encoding/asn1/der.c"
#include "crypto/pki/encoding/asn1/derseq.c"
#include "crypto/pki/encoding/asn1/derval.c"
#include "crypto/pki/encoding/x509/basicconstraints.c"
#include "crypto/pki/encoding/x509/certpolicies.c"
#include "crypto/pki/encoding/x509/chain.c"
#include "crypto/pki/encoding/x509/dirstring.c"
#include "crypto/pki/encoding/x509/dirstring_atv.c"
#include "crypto/pki/encoding/x509/dirstring_norm.c"
#include "crypto/pki/encoding/x509/dirstring_prep.c"
#include "crypto/pki/encoding/x509/dirstring_table.c"
#include "crypto/pki/encoding/x509/dirstring_transcode.c"
#include "crypto/pki/encoding/x509/ec_pubkey.c"
#include "crypto/pki/encoding/x509/ec_pubkey_p384.c"
#include "crypto/pki/encoding/x509/eku.c"
#include "crypto/pki/encoding/x509/keyusage.c"
#include "crypto/pki/encoding/x509/nameconstraints.c"
#include "crypto/pki/encoding/x509/nameconstraints_bounds.c"
#include "crypto/pki/encoding/x509/nameconstraints_nc.c"
#include "crypto/pki/encoding/x509/nameconstraints_typed.c"
#include "crypto/pki/encoding/x509/policyconstraints.c"
#include "crypto/pki/encoding/x509/policymap.c"
#include "crypto/pki/encoding/x509/policytree.c"
#include "crypto/pki/encoding/x509/policytree_map.c"
#include "crypto/pki/encoding/x509/policytree_node.c"
#include "crypto/pki/encoding/x509/rsa_pubkey.c"
#include "crypto/pki/encoding/x509/san.c"
#include "crypto/pki/encoding/x509/san_ipv4.c"
#include "crypto/pki/encoding/x509/san_x509.c"
#include "crypto/pki/encoding/x509/sigalgoid.c"
#include "crypto/pki/encoding/x509/sigalgoid_pss.c"
#include "crypto/pki/encoding/x509/spki.c"
#include "crypto/pki/encoding/x509/validity.c"
#include "crypto/pki/encoding/x509/x509.c"
#include "crypto/pki/encoding/x509/x509_cursor.c"
#include "crypto/pki/encoding/x509/x509_ext.c"
#include "crypto/pki/encoding/x509/x509_ext_crit.c"
#include "crypto/pki/trust/castore/castore.c"
#include "crypto/pki/trust/castore/chainverify.c"
#include "crypto/pki/trust/castore/chainverify_ecdsa.c"
#include "crypto/pki/trust/castore/pathvalidate.c"
#include "crypto/pki/trust/castore/pathvalidate_path.c"
#include "crypto/pki/trust/castore/pathvalidate_policy.c"
#include "crypto/pki/trust/castore/pathvalidate_skipcerts.c"
#include "crypto/symmetric/aead/aes/aes.c"
#include "crypto/symmetric/aead/aes/aes_sbox.c"
#include "crypto/symmetric/aead/aes/aes_shift.c"
#include "crypto/symmetric/aead/chacha/aead.c"
#include "crypto/symmetric/aead/chacha/chacha20.c"
#include "crypto/symmetric/aead/chacha/poly1305.c"
#include "crypto/symmetric/aead/chacha/poly1305_full.c"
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
#include "tls/handshake/core/hrr/hrr_build.c"
#include "tls/handshake/core/hrr/hrr_detect.c"
#include "tls/handshake/core/tls/aead_params.c"
#include "tls/handshake/core/tls/alpn.c"
#include "tls/handshake/core/tls/alpn_match.c"
#include "tls/handshake/core/tls/cert.c"
#include "tls/handshake/core/tls/certverify.c"
#include "tls/handshake/core/tls/clienthello.c"
#include "tls/handshake/core/tls/ext_algs.c"
#include "tls/handshake/core/tls/ext_block.c"
#include "tls/handshake/core/tls/ext_keyshare.c"
#include "tls/handshake/core/tls/ext_versions.c"
#include "tls/handshake/core/tls/finished.c"
#include "tls/handshake/core/tls/handshake.c"
#include "tls/handshake/core/tls/hp_select.c"
#include "tls/handshake/core/tls/master.c"
#include "tls/handshake/core/tls/schedule.c"
#include "tls/handshake/core/tls/serverhello.c"
#include "tls/handshake/core/tls/serverhello_ext.c"
#include "tls/handshake/core/tls/serverhello_ver.c"
#include "tls/handshake/core/tls/sni.c"
#include "tls/handshake/core/tls/suitehash.c"
#include "tls/handshake/core/tls/tpext.c"
#include "tls/handshake/core/tls/transcript.c"
#include "tls/handshake/core/tls/x25519.c"
#include "tls/handshake/core/tls/x25519_clamp.c"
#include "tls/handshake/core/tls/x25519_fe.c"
#include "tls/handshake/roles/tcpclient/tlsc.c"
#include "tls/handshake/roles/tcpclient/tlsc_alert.c"
#include "tls/handshake/roles/tcpclient/tlsc_alpn.c"
#include "tls/handshake/roles/tcpclient/tlsc_cert.c"
#include "tls/handshake/roles/tcpclient/tlsc_ee.c"
#include "tls/handshake/roles/tcpclient/tlsc_fin.c"
#include "tls/handshake/roles/tcpclient/tlsc_flight.c"
#include "tls/handshake/roles/tcpclient/tlsc_msgbuf.c"
#include "tls/handshake/roles/tcpclient/tlsc_post.c"
#include "tls/handshake/roles/tcpclient/tlsc_record.c"
#include "tls/keys/xkeys/xkeys.c"
#include "tls/record/tlsrec.c"
#include "tls/record/tlsrec_keys.c"
#include "tls/record/tlsrec_ku.c"
#include "tls/record/tlsrec_open.c"
#include "transport/packet/protect/hp/hp.c"
#include "transport/packet/protect/hp/hp_chacha.c"
#include "transport/packet/protect/protect/protect.c"
#include "transport/packet/protect/protect_suite/aead_suite.c"
#include "transport/packet/protect/protect_suite/hp_suite.c"
#include "transport/version/version/v2keys.c"

static tlsc          fz_c;
static castore       fz_cs;
static castore_entry fz_ent[1];
static u8            fz_out[256];
static u8            fz_app[TLSC_RX_CAP];

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8         seed[64];
  wired_obuf out = {fz_out, sizeof(fz_out), 0};
  wired_obuf app = {fz_app, sizeof(fz_app), 0};
  for (usz i = 0; i < 64; i++) {
    seed[i] = (u8)i;
  }
  castore_init(&fz_cs, fz_ent, 1);
  castore_add(&fz_cs, wired_span_of(tlsco_root, sizeof(tlsco_root)));
  /* cfg.alpn (empty here) is a caller-chosen value tlsc_cfg_ok validates
   * once at tlsc_start, not peer/attacker-controlled wire data -- out of
   * this harness's "input == the server's byte stream" scope. The
   * peer-controlled counterpart, the EncryptedExtensions ALPN reply
   * (tlsc_alpn_reply_ok / tls_alpn_member), IS exercised below: data is
   * fed as that byte stream and can drive the client to TLSC_WAIT_EE. */
  tlsc_start_seeded(
      &fz_c,
      &(tlsc_cfg){
          &fz_cs, wired_span_of((const u8*)"nip05.test", 10), 20270101000000ull,
          wired_span_of(0, 0)},
      seed, &out);
  for (size_t off = 0; off < size && tlsc_live(&fz_c);) {
    wired_mspan room = tlsc_room(&fz_c);
    size_t      k    = size - off < room.n ? size - off : room.n;
    bytes_memcpy(room.p, data + off, k);
    off += k;
    out.len = 0;
    app.len = 0;
    tlsc_take(&fz_c, (usz)k, &out, &app);
  }
  out.len = 0;
  tlsc_close(&fz_c, &out);
  return 0;
}
