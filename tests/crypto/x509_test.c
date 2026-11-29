#include "crypto/pki/encoding/x509/x509.h"

#include "common/bytes/util/bytes.h"
#include "crypto/pki/encoding/asn1/derval.h"
#include "crypto/pki/encoding/x509/x509_impl.h"
#include "test.h"
#include "x509_golden.h"

/* RFC 5280 4.1. The three top-level fields are split out of a real cert. */
static void test_x509_parse_golden(void) {
  x509 c;
  CHECK(x509_parse(wired_span_of(x509_golden, sizeof(x509_golden)), &c) == 1);
  /* tbsCertificate spans offset 4..309 (header included). */
  CHECK(c.tbs.p == x509_golden + 4 && c.tbs.n == 305);
  /* signatureAlgorithm OID is ecdsa-with-SHA256. */
  CHECK(
      der_oid_equal(
          c.sig_alg_oid, wired_span_of(
                             x509_golden_oid_ecdsa_sha256,
                             sizeof(x509_golden_oid_ecdsa_sha256))) == 1);
  /* signatureValue BIT STRING value is 71 octets (at offset 323). */
  CHECK(c.sig.p == x509_golden + 323 && c.sig.n == 71);
  /* RFC 5280 4.1.2.3: tbs signature AlgorithmIdentifier value, offset 37. */
  CHECK(c.tbs_sig_alg.p == x509_golden + 37 && c.tbs_sig_alg.n == 10);
  CHECK(x509_sigalg_consistent(&c) == 1);
  /* RFC 5280 4.1.2.2: the 20-octet serialNumber at offset 15 follows [0]. */
  derseq     cur;
  u8         tag;
  wired_span serial;
  CHECK(x509_tbs_cursor(c.tbs, &cur) == 1);
  CHECK(derseq_next(&cur, &tag, &serial) == 1);
  CHECK(serial.p == x509_golden + 15 && serial.n == 20);
}

/* RFC 5280 4.1.1.2: OID and parameter octets must both match; an inner
 * AlgorithmIdentifier with no OID (a NULL here) matches nothing. */
static void test_x509_sigalg_params_and_no_oid(void) {
  static const u8 null[] = {0x05, 0x00};
  x509            c;
  CHECK(x509_parse(wired_span_of(x509_golden, sizeof(x509_golden)), &c) == 1);
  c.sig_alg_params = wired_span_of(null, 2);
  CHECK(x509_sigalg_consistent(&c) == 0);
  c.sig_alg_params = wired_span_of(0, 0);
  c.tbs_sig_alg    = wired_span_of(null, 2);
  CHECK(x509_sigalg_consistent(&c) == 0);
}

/* v2 Certificate { tbs { [0] v2, NULL, alg { OID 2a|inner }, NULL x4,
 * [1] issuerUniqueID, [2] subjectUniqueID }, alg { OID 2a }, BIT STRING }. */
#define X509T_UID_CERT(inner)                                   \
  {0x30, 0x26, 0x30, 0x1c, 0xa0, 0x03,  0x02, 0x01, 0x01, 0x05, \
   0x00, 0x30, 0x03, 0x06, 0x01, inner, 0x05, 0x00, 0x05, 0x00, \
   0x05, 0x00, 0x05, 0x00, 0xa1, 0x02,  0x00, 0xff, 0xa2, 0x02, \
   0x00, 0xff, 0x30, 0x03, 0x06, 0x01,  0x2a, 0x03, 0x01, 0x00}

/* RFC 5280 4.1.2.3 / 4.1.2.8: with issuerUniqueID and subjectUniqueID
 * present the inner sigalg is still the tbs's second element, and an inner
 * OID differing from the outer one is still a mismatch. */
static void test_x509_sigalg_with_unique_ids(void) {
  static const u8 same[] = X509T_UID_CERT(0x2a);
  static const u8 diff[] = X509T_UID_CERT(0x2b);
  x509            c;
  CHECK(x509_parse(wired_span_of(same, sizeof same), &c) == 1);
  CHECK(c.tbs_sig_alg.p == same + 13 && c.tbs_sig_alg.n == 3);
  CHECK(x509_sigalg_consistent(&c) == 1);
  CHECK(x509_parse(wired_span_of(diff, sizeof diff), &c) == 1);
  CHECK(x509_sigalg_consistent(&c) == 0);
}

static void test_x509_truncated(void) {
  x509 c;
  CHECK(x509_parse(wired_span_of(x509_golden, 10), &c) == 0);
  CHECK(x509_parse(wired_span_of(x509_golden, 0), &c) == 0);
}

/* A SEQUENCE whose first element is an INTEGER (not the tbs SEQUENCE). */
static void test_x509_not_tbs_seq(void) {
  const u8 bad[] = {0x30, 0x03, 0x02, 0x01, 0x05};
  x509     c;
  CHECK(x509_parse(wired_span_of(bad, sizeof(bad)), &c) == 0);
}

/* Top-level tag is not SEQUENCE. */
static void test_x509_not_seq(void) {
  const u8 bad[] = {0x02, 0x01, 0x05};
  x509     c;
  CHECK(x509_parse(wired_span_of(bad, sizeof(bad)), &c) == 0);
}

/* Six NULL elements standing in for serialNumber..subjectPublicKeyInfo, so
 * x509_tbs_cursor's skip(6) lands past them. */
#define X509T_DUMMY6 \
  0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00

/* A tbs SEQUENCE with no [3] extensions element at all. */
static const u8 x509t_tbs_no_ext[] = {0x30, 0x0c, X509T_DUMMY6};

/* id-ce-basicConstraints = 2.5.29.19, critical TRUE, extnValue OCTET STRING
 * wrapping an empty SEQUENCE (value not inspected by this test). */
#define X509T_EXT_BC_CRIT \
  0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x00

/* An extnID this SDK does not know (2.5.29.99), critical TRUE. */
#define X509T_EXT_UNKNOWN_CRIT \
  0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x63, 0x01, 0x01, 0xff, 0x04, 0x00

/* The same unknown extnID, critical FALSE (explicit). */
#define X509T_EXT_UNKNOWN_NONCRIT \
  0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x63, 0x01, 0x01, 0x00, 0x04, 0x00

/* The same unknown extnID with critical omitted (DER default FALSE). */
#define X509T_EXT_UNKNOWN_DEFAULT \
  0x30, 0x07, 0x06, 0x03, 0x55, 0x1d, 0x63, 0x04, 0x00

/* id-ce-certificatePolicies = 2.5.29.32, critical TRUE. This SDK interprets
 * certificatePolicies (RFC 5280 4.2.1.4, via x509_policy_graph), so a
 * critical instance is a known extension and does not itself trigger
 * unknown-critical rejection. */
#define X509T_EXT_CERT_POLICIES_CRIT \
  0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x01, 0x01, 0xff, 0x04, 0x00

/* tbs = dummy6 ++ [3] { SEQUENCE { one Extension } }. */
static const u8 x509t_tbs_bc_crit[] = {0x30, 0x1c, X509T_DUMMY6,     0xa3, 0x0e,
                                       0x30, 0x0c, X509T_EXT_BC_CRIT};

static const u8 x509t_tbs_unknown_crit[] = {
    0x30, 0x1c, X509T_DUMMY6, 0xa3, 0x0e, 0x30, 0x0c, X509T_EXT_UNKNOWN_CRIT};

static const u8 x509t_tbs_unknown_noncrit[] = {
    0x30, 0x1c, X509T_DUMMY6, 0xa3,
    0x0e, 0x30, 0x0c,         X509T_EXT_UNKNOWN_NONCRIT};

static const u8 x509t_tbs_unknown_default[] = {
    0x30, 0x19, X509T_DUMMY6, 0xa3,
    0x0b, 0x30, 0x09,         X509T_EXT_UNKNOWN_DEFAULT};

/* tbs = dummy6 ++ [3] { SEQUENCE { known-critical, unknown-critical } }. */
static const u8 x509t_tbs_cert_policies_crit[] = {
    0x30, 0x1c, X509T_DUMMY6, 0xa3,
    0x0e, 0x30, 0x0c,         X509T_EXT_CERT_POLICIES_CRIT};

static const u8 x509t_tbs_mixed[] = {
    0x30,
    0x28,
    X509T_DUMMY6,
    0xa3,
    0x1a,
    0x30,
    0x18,
    X509T_EXT_BC_CRIT,
    X509T_EXT_UNKNOWN_CRIT};

/* tbs = dummy6 ++ [3] { SEQUENCE { basicConstraints, basicConstraints } }:
 * the same extnID twice (RFC 5280 4.2 "MUST NOT include more than one
 * instance of a particular extension"). */
static const u8 x509t_tbs_dup_bc[] = {
    0x30,
    0x28,
    X509T_DUMMY6,
    0xa3,
    0x1a,
    0x30,
    0x18,
    X509T_EXT_BC_CRIT,
    X509T_EXT_BC_CRIT};

/* RFC 5280 4.2: a repeated extnID is a duplicate extension (CVE-2024-12243
 * class: a second nameConstraints/any instance must not be silently
 * ignored). */
static void test_x509_duplicate_extension_rejected(void) {
  CHECK(
      x509_has_duplicate_ext(
          wired_span_of(x509t_tbs_dup_bc, sizeof(x509t_tbs_dup_bc))) == 1);
}

/* Two different extnIDs, or no extensions at all, are not duplicates. */
static void test_x509_distinct_extensions_not_duplicate(void) {
  CHECK(
      x509_has_duplicate_ext(
          wired_span_of(x509t_tbs_mixed, sizeof(x509t_tbs_mixed))) == 0);
  CHECK(
      x509_has_duplicate_ext(
          wired_span_of(x509t_tbs_no_ext, sizeof(x509t_tbs_no_ext))) == 0);
}

/* RFC 5280 4.2: no extensions at all is not a rejection. */
static void test_unknown_critical_no_extensions(void) {
  CHECK(
      x509_has_unknown_critical(
          wired_span_of(x509t_tbs_no_ext, sizeof(x509t_tbs_no_ext))) == 0);
}

/* A known critical extension (basicConstraints) does not trigger rejection.
 */
static void test_unknown_critical_known_ext_ok(void) {
  CHECK(
      x509_has_unknown_critical(
          wired_span_of(x509t_tbs_bc_crit, sizeof(x509t_tbs_bc_crit))) == 0);
}

/* RFC 5280 4.2: an unrecognized extnID marked critical TRUE is rejected. */
static void test_unknown_critical_rejects(void) {
  CHECK(
      x509_has_unknown_critical(wired_span_of(
          x509t_tbs_unknown_crit, sizeof(x509t_tbs_unknown_crit))) == 1);
}

/* An unrecognized extnID marked critical FALSE is not rejected. */
static void test_unknown_noncritical_ok(void) {
  CHECK(
      x509_has_unknown_critical(wired_span_of(
          x509t_tbs_unknown_noncrit, sizeof(x509t_tbs_unknown_noncrit))) == 0);
}

/* An unrecognized extnID with critical omitted defaults to FALSE (X.690
 * DEFAULT), so it is not rejected. */
static void test_unknown_critical_default_false(void) {
  CHECK(
      x509_has_unknown_critical(wired_span_of(
          x509t_tbs_unknown_default, sizeof(x509t_tbs_unknown_default))) == 0);
}

/* RFC 5280 4.2.1.4: a critical certificatePolicies extension is a known
 * extnID (this SDK interprets it via x509_policy_graph), so it does not
 * trigger unknown-critical rejection on its own. */
static void test_critical_certificate_policies_known(void) {
  CHECK(
      x509_has_unknown_critical(wired_span_of(
          x509t_tbs_cert_policies_crit,
          sizeof(x509t_tbs_cert_policies_crit))) == 0);
}

/* One known-critical and one unknown-critical extension: rejected because of
 * the second. */
static void test_unknown_critical_mixed_rejects(void) {
  CHECK(
      x509_has_unknown_critical(
          wired_span_of(x509t_tbs_mixed, sizeof(x509t_tbs_mixed))) == 1);
}

/* RFC 5280 4.1: issuerUniqueID [1] IMPLICIT BIT STRING, one arbitrary octet
 * (0x00 unused-bits count, 0xff data). */
#define X509T_ISSUER_UID 0xa1, 0x03, 0x03, 0x02, 0x00, 0xff
/* RFC 5280 4.1: subjectUniqueID [2] IMPLICIT BIT STRING, same shape. */
#define X509T_SUBJECT_UID 0xa2, 0x03, 0x03, 0x02, 0x00, 0xff

/* tbs = dummy6 ++ issuerUniqueID[1] ++ [3] { one known-critical ext }. A v2/v3
 * cert carrying only issuerUniqueID must still resolve its extensions. */
static const u8 x509t_tbs_uid1_ext[] = {
    0x30, 0x22, X509T_DUMMY6, X509T_ISSUER_UID, 0xa3,
    0x0e, 0x30, 0x0c,         X509T_EXT_BC_CRIT};

/* tbs = dummy6 ++ issuerUniqueID[1] ++ subjectUniqueID[2] ++ [3] { ext }. */
static const u8 x509t_tbs_uid12_ext[] = {
    0x30, 0x28, X509T_DUMMY6, X509T_ISSUER_UID, X509T_SUBJECT_UID, 0xa3,
    0x0e, 0x30, 0x0c,         X509T_EXT_BC_CRIT};

/* tbs = dummy6 ++ subjectUniqueID[2] only ++ [3] { ext }. issuerUniqueID may
 * be absent while subjectUniqueID is present (both are independently
 * OPTIONAL). */
static const u8 x509t_tbs_uid2_ext[] = {
    0x30, 0x22, X509T_DUMMY6, X509T_SUBJECT_UID, 0xa3,
    0x0e, 0x30, 0x0c,         X509T_EXT_BC_CRIT};

/* RFC 5280 4.1: a certificate carrying issuerUniqueID [1] must still reach
 * and correctly classify its extensions instead of the [1] element being
 * mistaken for (or blocking discovery of) the [3] extensions element. */
static void test_unique_id_issuer_only_reaches_extensions(void) {
  CHECK(
      x509_has_unknown_critical(
          wired_span_of(x509t_tbs_uid1_ext, sizeof(x509t_tbs_uid1_ext))) == 0);
}

/* Both issuerUniqueID and subjectUniqueID present: extensions still reached.
 */
static void test_unique_id_both_reaches_extensions(void) {
  CHECK(
      x509_has_unknown_critical(wired_span_of(
          x509t_tbs_uid12_ext, sizeof(x509t_tbs_uid12_ext))) == 0);
}

/* subjectUniqueID alone (no issuerUniqueID): extensions still reached. */
static void test_unique_id_subject_only_reaches_extensions(void) {
  CHECK(
      x509_has_unknown_critical(
          wired_span_of(x509t_tbs_uid2_ext, sizeof(x509t_tbs_uid2_ext))) == 0);
}

#define X509T_SPAN(a) wired_span_of(a, sizeof(a))

/* RFC 5280 4.1: Certificate ::= SEQUENCE { tbsCertificate,
 * signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING }. An
 * empty SEQUENCE, a missing or non-SEQUENCE signatureAlgorithm, and a
 * missing signatureValue are each rejected. */
static void test_x509_missing_fields(void) {
  static const u8 empty[]   = {0x30, 0x00};
  static const u8 no_alg[]  = {0x30, 0x02, 0x30, 0x00};
  static const u8 set_alg[] = {0x30, 0x06, 0x30, 0x00, 0x31, 0x00, 0x03, 0x00};
  static const u8 no_sig[]  = {0x30, 0x07, 0x30, 0x00, 0x30,
                               0x03, 0x06, 0x01, 0x2a};
  x509            c;
  CHECK(x509_parse(X509T_SPAN(empty), &c) == 0);
  CHECK(x509_parse(X509T_SPAN(no_alg), &c) == 0);
  CHECK(x509_parse(X509T_SPAN(set_alg), &c) == 0);
  CHECK(x509_parse(X509T_SPAN(no_sig), &c) == 0);
}

/* RFC 5280 4.1: a tbs that is not a SEQUENCE, or whose issuerUniqueID [1]
 * overruns the tbs, never reaches its extensions. */
static void test_x509_at_extensions_malformed(void) {
  static const u8 set[]     = {0x31, 0x00};
  static const u8 uid_run[] = {0x30, 0x0e, X509T_DUMMY6, 0xa1, 0x05};
  derseq          c;
  CHECK(x509_at_extensions(X509T_SPAN(set), &c) == 0);
  CHECK(x509_at_extensions(X509T_SPAN(uid_run), &c) == 0);
}

/* tbs = dummy6 ++ [3] { SEQUENCE { Extension { NULL } } }: no extnID. */
static const u8 x509t_tbs_no_extnid[] = {
    0x30, 0x14, X509T_DUMMY6, 0xa3, 0x06, 0x30, 0x04, 0x30, 0x02, 0x05, 0x00};
/* tbs = dummy6 ++ [3] { SEQUENCE { Extension { basicConstraints } } }: no
 * extnValue. */
static const u8 x509t_tbs_no_extnvalue[] = {
    0x30, 0x17, X509T_DUMMY6, 0xa3, 0x09, 0x30, 0x07,
    0x30, 0x05, 0x06,         0x03, 0x55, 0x1d, 0x13};

/* RFC 5280 4.1.2.9 / 4.2: an Extension without an extnID cannot be
 * recognized, so it counts as unknown-critical (and is not a duplicate);
 * one without its extnValue OCTET STRING yields no value. */
static void test_x509_extension_missing_parts(void) {
  static const u8 oid_bc[] = {0x55, 0x1d, 0x13};
  wired_span      v;
  CHECK(x509_has_unknown_critical(X509T_SPAN(x509t_tbs_no_extnid)) == 1);
  CHECK(x509_has_duplicate_ext(X509T_SPAN(x509t_tbs_no_extnid)) == 0);
  CHECK(
      x509_find_ext(X509T_SPAN(x509t_tbs_no_extnid), X509T_SPAN(oid_bc), &v) ==
      0);
  CHECK(
      x509_find_ext(
          X509T_SPAN(x509t_tbs_no_extnvalue), X509T_SPAN(oid_bc), &v) == 0);
}

/* RFC 5280 4.1.2.9: critical is read from a whole Extension; one with no
 * extnID, or with nothing after it, is not critical. */
static void test_x509_ext_is_critical_short(void) {
  static const u8 no_oid[]   = {0x05, 0x00};
  static const u8 oid_only[] = {0x06, 0x03, 0x55, 0x1d, 0x13};
  CHECK(x509_ext_is_critical(X509T_SPAN(no_oid)) == 0);
  CHECK(x509_ext_is_critical(X509T_SPAN(oid_only)) == 0);
}

/* [3] { SEQUENCE { Extension { basicConstraints, OCTET STRING {} } } }. */
#define X509T_EXT_ONE \
  0xa3, 0x0b, 0x30, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x00

/* Certificate { tbs { ver ++ body6 ++ tail }, alg { OID 1.2 }, BIT STRING {}
 * } into out; x509_parse does not check the signature. body6 is NULLs with
 * an empty SEQUENCE in the signature AlgorithmIdentifier slot. */
static wired_span x509t_cert(wired_span ver, wired_span tail, u8 out[64]) {
  static const u8 sig[] = {0x30, 0x03, 0x06, 0x01, 0x2a, 0x03, 0x01, 0x00};
  static const u8 d6[]  = {0x05, 0x00, 0x30, 0x00, 0x05, 0x00,
                           0x05, 0x00, 0x05, 0x00, 0x05, 0x00};
  usz             tn    = ver.n + sizeof d6 + tail.n;
  out[0]                = 0x30;
  out[1]                = (u8)(2 + tn + sizeof sig);
  out[2]                = 0x30;
  out[3]                = (u8)tn;
  bytes_memcpy(out + 4, ver.p, ver.n);
  bytes_memcpy(out + 4 + ver.n, d6, sizeof d6);
  bytes_memcpy(out + 4 + ver.n + sizeof d6, tail.p, tail.n);
  bytes_memcpy(out + 4 + tn, sig, sizeof sig);
  return wired_span_of(out, 4 + tn + sizeof sig);
}

static int x509t_ver_parses(wired_span ver, wired_span tail) {
  u8   buf[64];
  x509 c;
  return x509_parse(x509t_cert(ver, tail, buf), &c);
}

/* RFC 5280 4.1.2.1 / 4.1.2.8 / 4.1.2.9: version is absent (v1) or 0..2;
 * extensions [3] need v3 (2), unique IDs [1]/[2] need v2 or v3. */
static void test_x509_version_gates_fields(void) {
  static const u8 v1[]   = {0xa0, 0x03, 0x02, 0x01, 0x00};
  static const u8 v2[]   = {0xa0, 0x03, 0x02, 0x01, 0x01};
  static const u8 v3[]   = {0xa0, 0x03, 0x02, 0x01, 0x02};
  static const u8 v4[]   = {0xa0, 0x03, 0x02, 0x01, 0x03};
  static const u8 ext[]  = {X509T_EXT_ONE};
  static const u8 iuid[] = {0xa1, 0x02, 0x00, 0xff};
  static const u8 suid[] = {0xa2, 0x02, 0x00, 0xff};
  wired_span      none   = wired_span_of(0, 0);
  CHECK(x509t_ver_parses(none, X509T_SPAN(ext)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v1), X509T_SPAN(ext)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v2), X509T_SPAN(ext)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(ext)) == 1);
  CHECK(x509t_ver_parses(none, none) == 1);
  CHECK(x509t_ver_parses(X509T_SPAN(v4), none) == 0);
  CHECK(x509t_ver_parses(none, X509T_SPAN(iuid)) == 0);
  CHECK(x509t_ver_parses(none, X509T_SPAN(suid)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v2), X509T_SPAN(iuid)) == 1);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(suid)) == 1);
  CHECK(x509t_ver_parses(X509T_SPAN(v1), none) == 1);
}

/* RFC 5280 4.1 / 4.1.2.1: version is one INTEGER of 0..2 filling [0]; the
 * optional [1], [2], [3] come once each, in order, and end the tbs.
 * RFC 5280 4.1: [3] holds Extensions ::= SEQUENCE SIZE (1..MAX), so an
 * empty, truncated, zero-length or non-SEQUENCE [3] body is refused. */
static void test_x509_version_malformed(void) {
  static const u8 trail[]  = {0xa0, 0x05, 0x02, 0x01, 0x02, 0x05, 0x00};
  static const u8 multi[]  = {0xa0, 0x04, 0x02, 0x02, 0x00, 0x02};
  static const u8 octs[]   = {0xa0, 0x03, 0x04, 0x01, 0x02};
  static const u8 empty[]  = {0xa0, 0x02, 0x02, 0x00};
  static const u8 neg[]    = {0xa0, 0x03, 0x02, 0x01, 0x80};
  static const u8 v3[]     = {0xa0, 0x03, 0x02, 0x01, 0x02};
  static const u8 order[]  = {0xa3, 0x02, 0x30, 0x00, 0xa1, 0x02, 0x00, 0xff};
  static const u8 dup[]    = {0xa1, 0x02, 0x00, 0xff, 0xa1, 0x02, 0x00, 0xff};
  static const u8 unk[]    = {0xa4, 0x00};
  static const u8 after[]  = {X509T_EXT_ONE, 0x05, 0x00};
  static const u8 noseq[]  = {0xa3, 0x00};
  static const u8 cut[]    = {0xa3, 0x01, 0x00};
  static const u8 nil[]    = {0xa3, 0x02, 0x30, 0x00};
  static const u8 notseq[] = {0xa3, 0x02, 0x05, 0x00};
  wired_span      none     = wired_span_of(0, 0);
  CHECK(x509t_ver_parses(X509T_SPAN(trail), none) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(multi), none) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(octs), none) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(empty), none) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(neg), none) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(order)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(dup)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(unk)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(after)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(noseq)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(cut)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(nil)) == 0);
  CHECK(x509t_ver_parses(X509T_SPAN(v3), X509T_SPAN(notseq)) == 0);
}

/* tbs = dummy6 ++ [3] { SEQUENCE { Extension { oid 2.5.29.<arc>,
 * extnValue OCTET STRING val } } }, built into out (val short). */
static wired_span x509t_ext_tbs(u8 arc, const u8* val, usz vn, u8 out[64]) {
  static const u8 dummy6[] = {X509T_DUMMY6};
  const u8 ext[] = {0xa3,         (u8)(vn + 11), 0x30,  (u8)(vn + 9), 0x30,
                    (u8)(vn + 7), 0x06,          0x03,  0x55,         0x1d,
                    arc,          0x04,          (u8)vn};
  out[0]         = 0x30;
  out[1]         = (u8)(vn + 25);
  bytes_memcpy(out + 2, dummy6, sizeof(dummy6));
  bytes_memcpy(out + 14, ext, sizeof(ext));
  bytes_memcpy(out + 27, val, vn);
  return wired_span_of(out, 27 + vn);
}

/* 1 if x509_ski accepts the SKI extnValue val, its key id in *kid. */
static int x509t_ski(const u8* val, usz vn, wired_span* kid) {
  static u8 buf[64]; /* *kid points into it after return */
  return x509_ski(x509t_ext_tbs(0x0e, val, vn, buf), kid);
}

/* 1 if x509_akid accepts the AKI extnValue val, its key id in *kid. */
static int x509t_akid(const u8* val, usz vn, wired_span* kid) {
  static u8 buf[64]; /* *kid points into it after return */
  return x509_akid(x509t_ext_tbs(0x23, val, vn, buf), kid);
}

/* RFC 5280 4.2.1.2. SubjectKeyIdentifier: exactly one OCTET STRING. */
static void test_x509_ski_parse(void) {
  static const u8 ok[]    = {0x04, 0x02, 0xaa, 0xbb};
  static const u8 tag[]   = {0x05, 0x02, 0xaa, 0xbb};
  static const u8 trunc[] = {0x04, 0x05, 0xaa, 0xbb};
  static const u8 trail[] = {0x04, 0x01, 0xaa, 0xbb};
  static const u8 want[]  = {0xaa, 0xbb};
  wired_span      kid;
  CHECK(x509t_ski(ok, sizeof(ok), &kid) == 1);
  CHECK(bytes_span_eq(kid, wired_span_of(want, 2)) == 1);
  CHECK(x509t_ski(tag, sizeof(tag), &kid) == 0);
  CHECK(x509t_ski(trunc, sizeof(trunc), &kid) == 0);
  CHECK(x509t_ski(trail, sizeof(trail), &kid) == 0);
  CHECK(
      x509_ski(
          wired_span_of(x509t_tbs_no_ext, sizeof(x509t_tbs_no_ext)), &kid) ==
      0);
}

/* RFC 5280 4.2.1.1. AuthorityKeyIdentifier: one SEQUENCE whose first field
 * is keyIdentifier [0]. */
static void test_x509_akid_parse(void) {
  static const u8 ok[]    = {0x30, 0x04, 0x80, 0x02, 0xaa, 0xbb};
  static const u8 tag[]   = {0x31, 0x04, 0x80, 0x02, 0xaa, 0xbb};
  static const u8 only1[] = {0x30, 0x02, 0xa1, 0x00};
  static const u8 trunc[] = {0x30, 0x04, 0x80, 0x03, 0xaa, 0xbb};
  static const u8 trail[] = {0x30, 0x04, 0x80, 0x02, 0xaa, 0xbb, 0x00};
  static const u8 want[]  = {0xaa, 0xbb};
  wired_span      kid;
  CHECK(x509t_akid(ok, sizeof(ok), &kid) == 1);
  CHECK(bytes_span_eq(kid, wired_span_of(want, 2)) == 1);
  CHECK(x509t_akid(tag, sizeof(tag), &kid) == 0);
  CHECK(x509t_akid(only1, sizeof(only1), &kid) == 0);
  CHECK(x509t_akid(trunc, sizeof(trunc), &kid) == 0);
  CHECK(x509t_akid(trail, sizeof(trail), &kid) == 0);
}

void test_x509(void) {
  test_x509_version_gates_fields();
  test_x509_version_malformed();
  test_x509_missing_fields();
  test_x509_at_extensions_malformed();
  test_x509_extension_missing_parts();
  test_x509_ext_is_critical_short();
  test_x509_parse_golden();
  test_x509_sigalg_params_and_no_oid();
  test_x509_sigalg_with_unique_ids();
  test_x509_truncated();
  test_x509_not_tbs_seq();
  test_x509_not_seq();
  test_unknown_critical_no_extensions();
  test_unknown_critical_known_ext_ok();
  test_unknown_critical_rejects();
  test_unknown_noncritical_ok();
  test_unknown_critical_default_false();
  test_critical_certificate_policies_known();
  test_unknown_critical_mixed_rejects();
  test_unique_id_issuer_only_reaches_extensions();
  test_unique_id_both_reaches_extensions();
  test_unique_id_subject_only_reaches_extensions();
  test_x509_duplicate_extension_rejected();
  test_x509_distinct_extensions_not_duplicate();
  test_x509_ski_parse();
  test_x509_akid_parse();
}
