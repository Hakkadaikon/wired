#include "crypto/pki/encoding/x509/keyusage.h"

#include "test.h"

/* Six NULL elements standing in for serialNumber..subjectPublicKeyInfo, so
 * x509_tbs_cursor's skip(6) lands past them. */
#define KUT_DUMMY6 \
  0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00

/* id-ce-keyUsage = 2.5.29.15, extnValue OCTET STRING wrapping a KeyUsage
 * BIT STRING whose single data octet is `bits` under an unused-bits count of
 * `unused`. */
#define KUT_EXT_KU_U(unused, bits)                                            \
  0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04, 0x04, 0x03, 0x02, (unused), \
      (bits)
/* Unused-bits count 0: bit0..bit7 (digitalSignature..encipherOnly) are all
 * data, so no fixture carries a set padding bit. */
#define KUT_EXT_KU(bits) KUT_EXT_KU_U(0, bits)

/* tbs = dummy6 ++ [3] { SEQUENCE { one keyUsage Extension } }. */
#define KUT_TBS(bits) \
  0x30, 0x1d, KUT_DUMMY6, 0xa3, 0x0f, 0x30, 0x0d, KUT_EXT_KU(bits)
#define KUT_TBS_U(unused, bits) \
  0x30, 0x1d, KUT_DUMMY6, 0xa3, 0x0f, 0x30, 0x0d, KUT_EXT_KU_U(unused, bits)

static const u8 kut_tbs_no_ext[]       = {0x30, 0x0c, KUT_DUMMY6};
static const u8 kut_tbs_certsign[]     = {KUT_TBS(0x04)}; /* bit5 set */
static const u8 kut_tbs_digitalsig[]   = {KUT_TBS(0x80)}; /* bit0 set only */
static const u8 kut_tbs_all_low6[]     = {KUT_TBS(0xfc)}; /* bit0..5 all set */
static const u8 kut_tbs_keyagreement[] = {KUT_TBS(0x08)}; /* bit4 set only */
static const u8 kut_tbs_nonrepud[]     = {KUT_TBS(0x40)}; /* bit1 set only */
static const u8 kut_tbs_crlsign[]      = {KUT_TBS(0x02)}; /* bit6 set only */
/* keyAgreement (bit4) + encipherOnly (bit7): RFC 5480 3's admissible id-ecDH
 * combination. */
static const u8 kut_tbs_ecdh_agree_encipher[] = {KUT_TBS(0x09)};
/* keyAgreement (bit4) + digitalSignature (bit0): RFC 5480 3 forbids
 * digitalSignature alongside id-ecDH/id-ecMQV's keyAgreement. */
static const u8 kut_tbs_ecdh_agree_digitalsig[] = {KUT_TBS(0x88)};
/* keyAgreement (bit4) + keyCertSign (bit5): RFC 5480 3 forbids keyCertSign
 * alongside id-ecDH/id-ecMQV's keyAgreement. */
static const u8 kut_tbs_ecdh_agree_certsign[] = {KUT_TBS(0x0c)};

/* RFC 5280 4.2.1.3: keyUsage absent is unconstrained, so signing is
 * permitted by default. */
static void test_can_sign_no_extension(void) {
  CHECK(
      x509_can_sign_certs(
          wired_span_of(kut_tbs_no_ext, sizeof(kut_tbs_no_ext))) == 1);
}

/* keyCertSign (bit5) set: permitted. */
static void test_can_sign_certsign_set(void) {
  CHECK(
      x509_can_sign_certs(
          wired_span_of(kut_tbs_certsign, sizeof(kut_tbs_certsign))) == 1);
}

/* Only digitalSignature (bit0) set, keyCertSign absent: rejected. */
static void test_can_sign_certsign_unset(void) {
  CHECK(
      x509_can_sign_certs(
          wired_span_of(kut_tbs_digitalsig, sizeof(kut_tbs_digitalsig))) == 0);
}

/* bit0..5 set, keyCertSign among others: permitted. */
static void test_can_sign_certsign_among_others(void) {
  CHECK(
      x509_can_sign_certs(
          wired_span_of(kut_tbs_all_low6, sizeof(kut_tbs_all_low6))) == 1);
}

/* RFC 9295 3: keyUsage absent is unconstrained, so key agreement is
 * permitted by default. */
static void test_keyagreement_no_extension(void) {
  CHECK(
      x509_keyagreement_ok(
          wired_span_of(kut_tbs_no_ext, sizeof(kut_tbs_no_ext))) == 1);
}

/* keyAgreement (bit4) set: permitted. */
static void test_keyagreement_bit_set(void) {
  CHECK(
      x509_keyagreement_ok(wired_span_of(
          kut_tbs_keyagreement, sizeof(kut_tbs_keyagreement))) == 1);
}

/* keyCertSign set but not keyAgreement: rejected. */
static void test_keyagreement_bit_unset(void) {
  CHECK(
      x509_keyagreement_ok(
          wired_span_of(kut_tbs_certsign, sizeof(kut_tbs_certsign))) == 0);
}

/* RFC 9295 3: keyUsage absent is unconstrained, so an end-entity Ed25519/
 * Ed448 cert may sign by default. */
static void test_ed_leaf_sig_no_extension(void) {
  CHECK(
      x509_ed_leaf_sig_ok(
          wired_span_of(kut_tbs_no_ext, sizeof(kut_tbs_no_ext))) == 1);
}

/* digitalSignature (bit0) alone: permitted. */
static void test_ed_leaf_sig_digitalsignature(void) {
  CHECK(
      x509_ed_leaf_sig_ok(
          wired_span_of(kut_tbs_digitalsig, sizeof(kut_tbs_digitalsig))) == 1);
}

/* nonRepudiation (bit1) alone: permitted. */
static void test_ed_leaf_sig_nonrepudiation(void) {
  CHECK(
      x509_ed_leaf_sig_ok(
          wired_span_of(kut_tbs_nonrepud, sizeof(kut_tbs_nonrepud))) == 1);
}

/* Neither digitalSignature nor nonRepudiation, only keyAgreement: rejected.
 */
static void test_ed_leaf_sig_neither(void) {
  CHECK(
      x509_ed_leaf_sig_ok(wired_span_of(
          kut_tbs_keyagreement, sizeof(kut_tbs_keyagreement))) == 0);
}

/* RFC 9295 3: keyUsage absent is unconstrained, so a CA Ed25519/Ed448 cert
 * is admissible by default. */
static void test_ed_ca_no_extension(void) {
  CHECK(
      x509_ed_ca_ok(wired_span_of(kut_tbs_no_ext, sizeof(kut_tbs_no_ext))) ==
      1);
}

/* keyCertSign (bit5) alone: permitted for a CA Ed25519/Ed448 cert. */
static void test_ed_ca_keycertsign(void) {
  CHECK(
      x509_ed_ca_ok(
          wired_span_of(kut_tbs_certsign, sizeof(kut_tbs_certsign))) == 1);
}

/* RFC 9295 3: a CA Ed25519/Ed448 cert must assert keyCertSign, so cRLSign
 * (bit6) alone is rejected. */
static void test_ed_ca_crlsign_alone_rejected(void) {
  CHECK(
      x509_ed_ca_ok(wired_span_of(kut_tbs_crlsign, sizeof(kut_tbs_crlsign))) ==
      0);
}

/* extnValue BIT STRING 03 03 07 b0 b1: bit0..bit7 in b0, bit8 (decipherOnly)
 * as b1's MSB. */
#define KUT_EXT_KU2(b0, b1)                                               \
  0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04, 0x05, 0x03, 0x03, 0x07, \
      (b0), (b1)
#define KUT_TBS2(b0, b1) \
  0x30, 0x1e, KUT_DUMMY6, 0xa3, 0x10, 0x30, 0x0e, KUT_EXT_KU2(b0, b1)

/* `fn` applied to a tbs whose keyUsage octets are b0, b1. */
static int kut_ku2(int (*fn)(wired_span), u8 b0, u8 b1) {
  u8 t[] = {KUT_TBS2(b0, b1)};
  return fn(wired_span_of(t, sizeof(t)));
}

/* RFC 9295 3: id-X25519/id-X448 keyUsage MUST NOT assert digitalSignature,
 * nonRepudiation, keyEncipherment, dataEncipherment, keyCertSign or cRLSign
 * alongside keyAgreement. */
static void test_x25519_forbidden_bits(void) {
  CHECK(kut_ku2(x509_keyagreement_ok, 0x88, 0x00) == 0);
  CHECK(kut_ku2(x509_keyagreement_ok, 0x48, 0x00) == 0);
  CHECK(kut_ku2(x509_keyagreement_ok, 0x28, 0x00) == 0);
  CHECK(kut_ku2(x509_keyagreement_ok, 0x18, 0x00) == 0);
  CHECK(kut_ku2(x509_keyagreement_ok, 0x0c, 0x00) == 0);
  CHECK(kut_ku2(x509_keyagreement_ok, 0x0a, 0x00) == 0);
}

/* RFC 9295 3: one of encipherOnly/decipherOnly MAY be present, so either
 * alone passes and both together are rejected. */
static void test_x25519_encipher_decipher_at_most_one(void) {
  CHECK(kut_ku2(x509_keyagreement_ok, 0x09, 0x00) == 1);
  CHECK(kut_ku2(x509_keyagreement_ok, 0x08, 0x80) == 1);
  CHECK(kut_ku2(x509_keyagreement_ok, 0x09, 0x80) == 0);
}

/* RFC 9295 3: cRLSign alone satisfies an Ed25519/Ed448 end-entity cert. */
static void test_ed_leaf_sig_crlsign_alone(void) {
  CHECK(kut_ku2(x509_ed_leaf_sig_ok, 0x02, 0x00) == 1);
}

/* RFC 9295 3: an Ed25519/Ed448 end-entity keyUsage MUST NOT assert
 * keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, encipherOnly
 * or decipherOnly, even alongside digitalSignature. */
static void test_ed_leaf_sig_forbidden_bits(void) {
  CHECK(kut_ku2(x509_ed_leaf_sig_ok, 0xa0, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_leaf_sig_ok, 0x90, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_leaf_sig_ok, 0x88, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_leaf_sig_ok, 0x84, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_leaf_sig_ok, 0x81, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_leaf_sig_ok, 0x80, 0x80) == 0);
}

/* RFC 9295 3: an Ed25519/Ed448 CA keyUsage MUST assert keyCertSign, and may
 * add digitalSignature, nonRepudiation and cRLSign. */
static void test_ed_ca_requires_keycertsign(void) {
  CHECK(kut_ku2(x509_ed_ca_ok, 0x02, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_ca_ok, 0x80, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_ca_ok, 0xc6, 0x00) == 1);
}

/* RFC 9295 3: an Ed25519/Ed448 CA keyUsage MUST NOT assert keyEncipherment,
 * dataEncipherment, keyAgreement, encipherOnly or decipherOnly. */
static void test_ed_ca_forbidden_bits(void) {
  CHECK(kut_ku2(x509_ed_ca_ok, 0x24, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_ca_ok, 0x14, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_ca_ok, 0x0c, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_ca_ok, 0x05, 0x00) == 0);
  CHECK(kut_ku2(x509_ed_ca_ok, 0x04, 0x80) == 0);
}

/* Only keyAgreement, none of the admissible CA bits: rejected. */
static void test_ed_ca_none_admissible(void) {
  CHECK(
      x509_ed_ca_ok(wired_span_of(
          kut_tbs_keyagreement, sizeof(kut_tbs_keyagreement))) == 0);
}

/* RFC 5480 3: keyUsage absent is unconstrained, so an id-ecDH/id-ecMQV cert
 * is admissible by default. */
static void test_ecdh_keyusage_no_extension(void) {
  CHECK(
      x509_ecdh_keyusage_ok(
          wired_span_of(kut_tbs_no_ext, sizeof(kut_tbs_no_ext))) == 1);
}

/* keyAgreement (bit4) alone: permitted. */
static void test_ecdh_keyusage_agreement_alone(void) {
  CHECK(
      x509_ecdh_keyusage_ok(wired_span_of(
          kut_tbs_keyagreement, sizeof(kut_tbs_keyagreement))) == 1);
}

/* keyAgreement + encipherOnly: the RFC 5480 3 MAY combination, permitted. */
static void test_ecdh_keyusage_agreement_encipheronly(void) {
  CHECK(
      x509_ecdh_keyusage_ok(wired_span_of(
          kut_tbs_ecdh_agree_encipher, sizeof(kut_tbs_ecdh_agree_encipher))) ==
      1);
}

/* keyAgreement absent (only digitalSignature set): rejected. */
static void test_ecdh_keyusage_no_agreement(void) {
  CHECK(
      x509_ecdh_keyusage_ok(
          wired_span_of(kut_tbs_digitalsig, sizeof(kut_tbs_digitalsig))) == 0);
}

/* keyAgreement + digitalSignature: RFC 5480 3 MUST NOT combination,
 * rejected even though keyAgreement itself is set. */
static void test_ecdh_keyusage_forbidden_digitalsig(void) {
  CHECK(
      x509_ecdh_keyusage_ok(wired_span_of(
          kut_tbs_ecdh_agree_digitalsig,
          sizeof(kut_tbs_ecdh_agree_digitalsig))) == 0);
}

/* keyAgreement + keyCertSign: RFC 5480 3 MUST NOT combination, rejected. */
static void test_ecdh_keyusage_forbidden_certsign(void) {
  CHECK(
      x509_ecdh_keyusage_ok(wired_span_of(
          kut_tbs_ecdh_agree_certsign, sizeof(kut_tbs_ecdh_agree_certsign))) ==
      0);
}

/* keyAgreement (bit4, 0x08) + dataEncipherment (bit3, 0x10): RFC 8813 3
 * adds dataEncipherment to RFC 5480 3's MUST NOT list, so rejected. */
static void test_ecdh_keyusage_forbidden_dataencipherment(void) {
  static const u8 tbs[] = {KUT_TBS(0x18)};
  CHECK(x509_ecdh_keyusage_ok(wired_span_of(tbs, sizeof tbs)) == 0);
}

/* RFC 5480 3 / RFC 8813 3: "one of" encipherOnly/decipherOnly MAY ride with
 * keyAgreement, so either alone passes and both together are rejected. */
static void test_ecdh_keyusage_encipher_decipher_at_most_one(void) {
  CHECK(kut_ku2(x509_ecdh_keyusage_ok, 0x09, 0x00) == 1);
  CHECK(kut_ku2(x509_ecdh_keyusage_ok, 0x08, 0x80) == 1);
  CHECK(kut_ku2(x509_ecdh_keyusage_ok, 0x09, 0x80) == 0);
}

/* X.690 11.2.2: DER drops trailing zero bits, so a KeyUsage BIT STRING with
 * no data octets (03 01 00) present asserts no bit: keyCertSign and
 * digitalSignature both read as clear. */
static void test_ku_empty_bitstring_asserts_nothing(void) {
  static const u8 tbs[] = {0x30, 0x1c, KUT_DUMMY6, 0xa3, 0x0e, 0x30, 0x0c,
                           0x30, 0x0a, 0x06,       0x03, 0x55, 0x1d, 0x0f,
                           0x04, 0x03, 0x03,       0x01, 0x00};
  CHECK(x509_can_sign_certs(wired_span_of(tbs, sizeof(tbs))) == 0);
  CHECK(x509_digital_signature_ok(wired_span_of(tbs, sizeof(tbs))) == 0);
}

/* 1 if any keyUsage check lets tbs through. */
static int kut_any_ok(wired_span tbs) {
  return x509_can_sign_certs(tbs) | x509_digital_signature_ok(tbs) |
         x509_keyagreement_ok(tbs) | x509_ed_leaf_sig_ok(tbs) |
         x509_ed_ca_ok(tbs) | x509_ecdh_keyusage_ok(tbs);
}

/* RFC 5280 4.2.1.3 / 4.2: a keyUsage extension that is present but does not
 * decode is not "absent": every check fails closed. One extnValue holds an
 * INTEGER where the BIT STRING belongs (its octet would assert every bit),
 * the other a BIT STRING with no unused-bits octet (X.690 8.6.2). */
static void test_ku_malformed_fails_closed(void) {
  static const u8 not_bits[]  = {0x30, 0x1d, KUT_DUMMY6, 0xa3, 0x0f, 0x30, 0x0d,
                                 0x30, 0x0b, 0x06,       0x03, 0x55, 0x1d, 0x0f,
                                 0x04, 0x04, 0x02,       0x02, 0x02, 0xff};
  static const u8 no_unused[] = {0x30, 0x1b, KUT_DUMMY6, 0xa3, 0x0d, 0x30,
                                 0x0b, 0x30, 0x09,       0x06, 0x03, 0x55,
                                 0x1d, 0x0f, 0x04,       0x02, 0x03, 0x00};
  CHECK(!kut_any_ok(wired_span_of(not_bits, sizeof not_bits)));
  CHECK(!kut_any_ok(wired_span_of(no_unused, sizeof no_unused)));
}

/* `fn` applied to a tbs whose one keyUsage data octet is `bits` under an
 * unused-bits count of `unused`. */
static int kut_ku_u(int (*fn)(wired_span), u8 unused, u8 bits) {
  u8 t[] = {KUT_TBS_U(unused, bits)};
  return fn(wired_span_of(t, sizeof(t)));
}

/* X.690 8.6.2.2 / 11.2.1: the unused-bits count is 0..7 and, in DER, each
 * unused bit is zero. keyCertSign (bit5) rides in every octet here, so only
 * the padding decides. Boundaries: the lowest and the highest padding bit of
 * a count, counts 7 and 8, and decipherOnly's octet (count 7). */
static void test_ku_padding_bits(void) {
  CHECK(kut_ku_u(x509_can_sign_certs, 2, 0x04) == 1);
  CHECK(kut_ku_u(x509_can_sign_certs, 2, 0x05) == 0);
  CHECK(kut_ku_u(x509_can_sign_certs, 2, 0x06) == 0);
  CHECK(kut_ku_u(x509_can_sign_certs, 1, 0x06) == 1);
  CHECK(kut_ku_u(x509_can_sign_certs, 1, 0x05) == 0);
  CHECK(kut_ku_u(x509_can_sign_certs, 0, 0x07) == 1);
  CHECK(kut_ku_u(x509_can_sign_certs, 8, 0x04) == 0);
  CHECK(kut_ku_u(x509_can_sign_certs, 0xff, 0x04) == 0);
  CHECK(kut_ku_u(x509_digital_signature_ok, 7, 0x80) == 1);
  CHECK(kut_ku_u(x509_digital_signature_ok, 7, 0xc0) == 0);
  CHECK(kut_ku2(x509_can_sign_certs, 0x04, 0x80) == 1);
  CHECK(kut_ku2(x509_can_sign_certs, 0x04, 0xc0) == 0);
  CHECK(kut_ku2(x509_can_sign_certs, 0x04, 0x01) == 0);
}

/* X.690 8.6.2.3: a BIT STRING with no data octets has unused-bits count 0,
 * so 03 01 01 is malformed. No bit is set, so this fails closed with or
 * without the count check; it pins that outcome. */
static void test_ku_empty_bitstring_nonzero_unused(void) {
  static const u8 tbs[] = {0x30, 0x1c, KUT_DUMMY6, 0xa3, 0x0e, 0x30, 0x0c,
                           0x30, 0x0a, 0x06,       0x03, 0x55, 0x1d, 0x0f,
                           0x04, 0x03, 0x03,       0x01, 0x01};
  CHECK(!kut_any_ok(wired_span_of(tbs, sizeof tbs)));
}

void test_keyusage(void) {
  test_ku_padding_bits();
  test_ku_empty_bitstring_nonzero_unused();
  test_ku_malformed_fails_closed();
  test_ku_empty_bitstring_asserts_nothing();
  test_can_sign_no_extension();
  test_can_sign_certsign_set();
  test_can_sign_certsign_unset();
  test_can_sign_certsign_among_others();
  test_keyagreement_no_extension();
  test_keyagreement_bit_set();
  test_keyagreement_bit_unset();
  test_ed_leaf_sig_no_extension();
  test_ed_leaf_sig_digitalsignature();
  test_ed_leaf_sig_nonrepudiation();
  test_ed_leaf_sig_neither();
  test_ed_ca_no_extension();
  test_ed_ca_keycertsign();
  test_ed_ca_crlsign_alone_rejected();
  test_ed_ca_none_admissible();
  test_x25519_forbidden_bits();
  test_x25519_encipher_decipher_at_most_one();
  test_ed_leaf_sig_crlsign_alone();
  test_ed_leaf_sig_forbidden_bits();
  test_ed_ca_requires_keycertsign();
  test_ed_ca_forbidden_bits();
  test_ecdh_keyusage_no_extension();
  test_ecdh_keyusage_agreement_alone();
  test_ecdh_keyusage_agreement_encipheronly();
  test_ecdh_keyusage_no_agreement();
  test_ecdh_keyusage_forbidden_digitalsig();
  test_ecdh_keyusage_forbidden_certsign();
  test_ecdh_keyusage_forbidden_dataencipherment();
  test_ecdh_keyusage_encipher_decipher_at_most_one();
}
