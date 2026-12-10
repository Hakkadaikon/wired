#include "crypto/pki/encoding/x509/keyusage.h"

#include "crypto/pki/encoding/asn1/der.h"
#include "crypto/pki/encoding/x509/x509.h"

/* id-ce-keyUsage = 2.5.29.15 */
static const u8 oid_ku[] = {0x55, 0x1d, 0x0f};

/* RFC 5280 4.2.1.3. KeyUsage bit positions, numbered MSB-first from bit0. */
#define KEYUSAGE_BIT_DIGITALSIGNATURE 0
#define KEYUSAGE_BIT_NONREPUDIATION 1
#define KEYUSAGE_BIT_KEYENCIPHERMENT 2
#define KEYUSAGE_BIT_DATAENCIPHERMENT 3
#define KEYUSAGE_BIT_KEYAGREEMENT 4
#define KEYUSAGE_BIT_KEYCERTSIGN 5
#define KEYUSAGE_BIT_CRLSIGN 6
#define KEYUSAGE_BIT_ENCIPHERONLY 7
#define KEYUSAGE_BIT_DECIPHERONLY 8
#define KU_M(b) (1u << (b))
/* Not a KeyUsage bit: ku_mask sets it when encipherOnly and decipherOnly are
 * both asserted, so "not both" can sit in a forbid mask. */
#define KEYUSAGE_BIT_EO_AND_DO 9

/* X.690 8.6.2.2-3, 11.2.1. The unused-bits count is 0..7 (0 when there are
 * no data octets) and, in DER, every unused bit of the last octet is zero.
 * v has its count octet. */
static int ku_unused_ok(wired_span v) {
  u8 unused = v.p[0];
  if (v.n == 1) {
    return unused == 0;
  }
  return unused <= 7 && (v.p[v.n - 1] & ((1u << unused) - 1u)) == 0;
}

/* X.690 8.6. A DER BIT STRING value: a leading unused-bits count octet,
 * then the data octets, the padding as ku_unused_ok requires. */
static int ku_bitstring_wf(wired_span v) { return v.n >= 1 && ku_unused_ok(v); }

/* RFC 5280 4.2.1.3 / X.690 8.6. 1 if bit `pos` (MSB-first from the start of
 * the data octets, after the unused-bits count octet) is set. v passed
 * ku_bitstring_wf, so a padding bit never reads as set. A bit past the
 * encoded data is treated as absent (0), matching DER's convention that
 * trailing zero bits are omitted. */
static int ku_bit_set(wired_span v, usz pos) {
  usz byte_off = 1 + pos / 8;
  u8  mask     = (u8)(0x80 >> (pos % 8));
  if (byte_off >= v.n) {
    return 0;
  }
  return (v.p[byte_off] & mask) != 0;
}

/* X.690 8.6. val decodes as a well-formed BIT STRING TLV. */
static int ku_read_bitstring(wired_span val, wired_span* bits) {
  der_tlv t;
  if (!der_read(val, &t)) {
    return 0;
  }
  if (t.tag != DER_BIT_STRING) {
    return 0;
  }
  *bits = t.val;
  return ku_bitstring_wf(*bits);
}

/* The keyUsage extnValue: an OCTET STRING wrapping the KeyUsage BIT STRING.
 * 0 only when the extension is absent. One that does not decode yields no
 * bits, so every check (each needs some bit set) fails closed rather than
 * reading it as absent (RFC 5280 4.2). */
static int ku_locate(wired_span tbs, wired_span* bits) {
  wired_span val;
  if (!x509_find_ext(tbs, wired_span_of(oid_ku, sizeof(oid_ku)), &val)) {
    return 0;
  }
  if (!ku_read_bitstring(val, bits)) {
    *bits = wired_span_of(0, 0);
  }
  return 1;
}

/* Bit i of the result is KeyUsage bit i (RFC 5280 4.2.1.3), i = 0..8, plus
 * KEYUSAGE_BIT_EO_AND_DO. */
static u32 ku_mask(wired_span bits) {
  u32 m = 0;
  for (usz i = 0; i <= KEYUSAGE_BIT_DECIPHERONLY; i++) {
    m |= (u32)ku_bit_set(bits, i) << i;
  }
  u32 both =
      (m >> KEYUSAGE_BIT_ENCIPHERONLY) & (m >> KEYUSAGE_BIT_DECIPHERONLY);
  return m | ((both & 1u) << KEYUSAGE_BIT_EO_AND_DO);
}

/* m asserts at least one bit of `need` and no bit of `forbid`. An empty mask
 * (undecodable keyUsage) fails the `need` test, so it fails closed. */
static int ku_set_ok(u32 m, u32 need, u32 forbid) {
  return (m & need) != 0 && (m & forbid) == 0;
}

/* keyUsage absent -> 1 (RFC 5280 default: unconstrained); present -> the
 * need/forbid test on its bits. */
static int ku_check(wired_span tbs, u32 need, u32 forbid) {
  wired_span bits;
  if (!ku_locate(tbs, &bits)) {
    return 1;
  }
  return ku_set_ok(ku_mask(bits), need, forbid);
}

int x509_can_sign_certs(wired_span tbs) {
  return ku_check(tbs, KU_M(KEYUSAGE_BIT_KEYCERTSIGN), 0);
}

int x509_digital_signature_ok(wired_span tbs) {
  return ku_check(tbs, KU_M(KEYUSAGE_BIT_DIGITALSIGNATURE), 0);
}

#define KU_ENC_DEC \
  (KU_M(KEYUSAGE_BIT_KEYENCIPHERMENT) | KU_M(KEYUSAGE_BIT_DATAENCIPHERMENT))
#define KU_EO_DO \
  (KU_M(KEYUSAGE_BIT_ENCIPHERONLY) | KU_M(KEYUSAGE_BIT_DECIPHERONLY))
#define KU_SIGN \
  (KU_M(KEYUSAGE_BIT_DIGITALSIGNATURE) | KU_M(KEYUSAGE_BIT_NONREPUDIATION))
/* Key-agreement-only keys (RFC 9295 3, RFC 5480 3 / RFC 8813 3): no signing,
 * encipherment, keyCertSign or cRLSign; at most one of encipherOnly and
 * decipherOnly. */
#define KU_AGREE_FORBID                                    \
  (KU_SIGN | KU_ENC_DEC | KU_M(KEYUSAGE_BIT_KEYCERTSIGN) | \
   KU_M(KEYUSAGE_BIT_CRLSIGN) | KU_M(KEYUSAGE_BIT_EO_AND_DO))

/* RFC 9295 3. id-X25519/id-X448: keyAgreement required; at most one of
 * encipherOnly/decipherOnly; no signing, encipherment, keyCertSign or
 * cRLSign. */
int x509_keyagreement_ok(wired_span tbs) {
  return ku_check(tbs, KU_M(KEYUSAGE_BIT_KEYAGREEMENT), KU_AGREE_FORBID);
}

/* RFC 9295 3. id-Ed25519/id-Ed448 end entity: one of nonRepudiation,
 * digitalSignature, cRLSign; none of the encipherment, keyAgreement,
 * keyCertSign, encipherOnly, decipherOnly bits. */
int x509_ed_leaf_sig_ok(wired_span tbs) {
  return ku_check(
      tbs, KU_SIGN | KU_M(KEYUSAGE_BIT_CRLSIGN),
      KU_ENC_DEC | KU_M(KEYUSAGE_BIT_KEYAGREEMENT) |
          KU_M(KEYUSAGE_BIT_KEYCERTSIGN) | KU_EO_DO);
}

/* RFC 9295 3. id-Ed25519/id-Ed448 CA: keyCertSign (nonRepudiation,
 * digitalSignature, cRLSign optional); none of the encipherment,
 * keyAgreement, encipherOnly, decipherOnly bits. */
int x509_ed_ca_ok(wired_span tbs) {
  return ku_check(
      tbs, KU_M(KEYUSAGE_BIT_KEYCERTSIGN),
      KU_ENC_DEC | KU_M(KEYUSAGE_BIT_KEYAGREEMENT) | KU_EO_DO);
}

/* RFC 5480 3 / RFC 8813 3. id-ecDH/id-ecMQV SubjectPublicKeyInfo: keyUsage,
 * if present, MUST assert keyAgreement and MUST NOT assert digitalSignature,
 * nonRepudiation, keyEncipherment, dataEncipherment, keyCertSign, or cRLSign;
 * "one of" encipherOnly/decipherOnly MAY be asserted, so not both. Absent
 * keyUsage is unconstrained (RFC 5280 default). */
int x509_ecdh_keyusage_ok(wired_span tbs) {
  return ku_check(tbs, KU_M(KEYUSAGE_BIT_KEYAGREEMENT), KU_AGREE_FORBID);
}
