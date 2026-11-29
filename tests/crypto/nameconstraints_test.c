#include "crypto/pki/encoding/x509/nameconstraints.h"

#include "castore_nc_golden.h"
#include "common/bytes/util/bytes.h"
#include "crypto/pki/cert/selfcert/derenc.h"
#include "crypto/pki/encoding/x509/nameconstraints_impl.h"
#include "crypto/pki/encoding/x509/san.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "test.h"

/* All fixtures below were generated and byte-verified with a small Python
 * DER builder (tag+length-prefix TLVs composed bottom-up), not hand-counted,
 * to avoid the length-arithmetic mistakes that plague hand-written nested
 * DER. Structure of each:
 *   nct_name_a       = Name { RDN { commonName = "A" } }
 *   nct_name_a_child = Name { RDN { commonName = "A" }, RDN { OU = "x" } }
 *   nct_name_b       = Name { RDN { commonName = "B" } }
 *   tbs = dummy6 (six NULLs, see x509_test.c) ++ [3] { extensions } where
 *   the nameConstraints extension carries one GeneralSubtree whose base is
 *   the directoryName [4] nct_name_a. RFC 5280 Appendix A tags IMPLICITly:
 *   the [0]/[1] half's value is the SEQUENCE OF GeneralSubtree content
 *   itself (byte-verified against OpenSSL 3.0.13's emitted encoding). */

static const u8 nct_name_a[] = {
    0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x41,
};

static const u8 nct_name_a_child[] = {
    0x30, 0x18, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x13, 0x01, 0x41, 0x31, 0x0a, 0x30, 0x08,
    0x06, 0x03, 0x55, 0x04, 0x0b, 0x13, 0x01, 0x78,
};

/* nct_name_a with its CN value in lower case ("a"): RFC 5280 7.1 / RFC 4518
 * caseIgnoreMatch treats it as the same name, so a base spelled "A" must
 * still cover it. */
static const u8 nct_name_a_lower[] = {
    0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x61,
};

static const u8 nct_name_b[] = {
    0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x42,
};

/* dummy6, no [3] extensions element at all. */
static const u8 nct_tbs_no_ext[] = {
    0x30, 0x0c, 0x05, 0x00, 0x05, 0x00, 0x05,
    0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
};

/* dummy6 ++ [3] { nameConstraints { permittedSubtrees [0] { subtree
 * directoryName=nct_name_a } } }. */
static const u8 nct_tbs_permitted_a[] = {
    0x30, 0x2f, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0x05, 0x00, 0xa3, 0x21, 0x30, 0x1f, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x1e, 0x04, 0x16, 0x30, 0x14, 0xa0,
    0x12, 0x30, 0x10, 0xa4, 0x0e, 0x30, 0x0c, 0x31, 0x0a, 0x30,
    0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x41,
};

/* Same shape, excludedSubtrees [1] instead of permittedSubtrees [0]. */
static const u8 nct_tbs_excluded_a[] = {
    0x30, 0x2f, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0x05, 0x00, 0xa3, 0x21, 0x30, 0x1f, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x1e, 0x04, 0x16, 0x30, 0x14, 0xa1,
    0x12, 0x30, 0x10, 0xa4, 0x0e, 0x30, 0x0c, 0x31, 0x0a, 0x30,
    0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x41,
};

/* A child tbs carrying only the subject Name: placeholder serial,
 * signature, empty issuer, validity, then name, then a placeholder spki, so
 * x509_name_constraints_admit reads name as the child's subject. */
static int nct_admit_subject(wired_span issuer_tbs, wired_span name) {
  static const u8 head[] = {0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00};
  u8              child[64];
  child[0] = 0x30;
  child[1] = (u8)(sizeof(head) + name.n + 2);
  bytes_memcpy(child + 2, head, sizeof(head));
  bytes_memcpy(child + 2 + sizeof(head), name.p, name.n);
  child[2 + sizeof(head) + name.n] = 0x05;
  child[3 + sizeof(head) + name.n] = 0x00;
  return x509_name_constraints_admit(
      issuer_tbs, wired_span_of(child, 4 + sizeof(head) + name.n));
}

/* RFC 5280 4.2.1.10: no nameConstraints extension imposes no restriction. */
static void test_nc_absent_permits(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_no_ext, sizeof(nct_tbs_no_ext)),
          wired_span_of(nct_name_a, sizeof(nct_name_a))) == 1);
}

/* permittedSubtrees admits a subject Name equal to the subtree base. */
static void test_nc_permitted_exact_match_ok(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_permitted_a, sizeof(nct_tbs_permitted_a)),
          wired_span_of(nct_name_a, sizeof(nct_name_a))) == 1);
}

/* permittedSubtrees admits a subject Name with an extra RDN below the base
 * (a subtree member, not just the base itself). */
static void test_nc_permitted_child_ok(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_permitted_a, sizeof(nct_tbs_permitted_a)),
          wired_span_of(nct_name_a_child, sizeof(nct_name_a_child))) == 1);
}

/* permittedSubtrees rejects a subject Name outside every permitted subtree.
 */
static void test_nc_permitted_unrelated_rejected(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_permitted_a, sizeof(nct_tbs_permitted_a)),
          wired_span_of(nct_name_b, sizeof(nct_name_b))) == 0);
}

/* excludedSubtrees rejects a subject Name inside the excluded subtree. */
static void test_nc_excluded_match_rejected(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_excluded_a, sizeof(nct_tbs_excluded_a)),
          wired_span_of(nct_name_a, sizeof(nct_name_a))) == 0);
}

/* excludedSubtrees does not restrict a subject Name outside it. */
static void test_nc_excluded_unrelated_ok(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_excluded_a, sizeof(nct_tbs_excluded_a)),
          wired_span_of(nct_name_b, sizeof(nct_name_b))) == 1);
}

/* RFC 5280 7.1 / 4.2.1.10: an excludedSubtrees directoryName base must
 * match a subject that differs only by DirectoryString case; a byte-exact
 * prefix compare would let "CN=a" slip past an excluded "CN=A". */
static void test_nc_excluded_dn_case_mismatch_rejects(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_excluded_a, sizeof(nct_tbs_excluded_a)),
          wired_span_of(nct_name_a_lower, sizeof(nct_name_a_lower))) == 0);
}

/* The same equivalence on the permitted side: "CN=a" is inside the
 * permitted subtree "CN=A". */
static void test_nc_permitted_dn_case_mismatch_ok(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_permitted_a, sizeof(nct_tbs_permitted_a)),
          wired_span_of(nct_name_a_lower, sizeof(nct_name_a_lower))) == 1);
}

/* Same shape, excluded base Name { RDN { commonName = UTF8String "ZÉ" } }
 * (U+00C9). Subjects: CN "Zé" (U+00E9, RFC 4518 caseIgnoreMatch-equal), CN
 * "Bé" (different leading character), OU "Zé" (different attribute type). */
static const u8 nct_tbs_excl_ze_upper[] = {
    0x30, 0x31, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05,
    0x00, 0x05, 0x00, 0xa3, 0x23, 0x30, 0x21, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x1e, 0x04, 0x18, 0x30, 0x16, 0xa1, 0x14, 0x30, 0x12,
    0xa4, 0x10, 0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x03, 0x5a, 0xc3, 0x89,
};
static const u8 nct_name_ze_lower[] = {
    0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x03, 0x5a, 0xc3, 0xa9,
};
static const u8 nct_name_be_lower[] = {
    0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x03, 0x42, 0xc3, 0xa9,
};
static const u8 nct_name_ou_ze_lower[] = {
    0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03,
    0x55, 0x04, 0x0b, 0x0c, 0x03, 0x5a, 0xc3, 0xa9,
};

/* RFC 5280 4.2.1.10 / RFC 4518: a non-ASCII value this SDK cannot fold is
 * treated as possibly within an excluded base of the same type. */
static void test_nc_excluded_dn_non_ascii_case_rejects(void) {
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_excl_ze_upper, sizeof(nct_tbs_excl_ze_upper)),
          wired_span_of(nct_name_ze_lower, sizeof(nct_name_ze_lower))) == 0);
}

/* A different leading ASCII character, or a different attribute type,
 * still decides the name is outside the excluded base. */
static void test_nc_excluded_dn_non_ascii_unrelated_ok(void) {
  wired_span tbs =
      wired_span_of(nct_tbs_excl_ze_upper, sizeof(nct_tbs_excl_ze_upper));
  CHECK(
      nct_admit_subject(
          tbs, wired_span_of(nct_name_be_lower, sizeof(nct_name_be_lower))) ==
      1);
  CHECK(
      nct_admit_subject(
          tbs, wired_span_of(
                   nct_name_ou_ze_lower, sizeof(nct_name_ou_ze_lower))) == 1);
}

/* Permitted handling is unchanged: "Zé" is not admitted by a permitted
 * "ZÉ" (byte-exact for non-ASCII, fails closed). */
static void test_nc_permitted_dn_non_ascii_case_rejects(void) {
  u8 tbs[sizeof(nct_tbs_excl_ze_upper)];
  bytes_memcpy(tbs, nct_tbs_excl_ze_upper, sizeof(tbs));
  tbs[29] = NC_PERMITTED_TAG;
  CHECK(
      nct_admit_subject(
          wired_span_of(tbs, sizeof(tbs)),
          wired_span_of(nct_name_ze_lower, sizeof(nct_name_ze_lower))) == 0);
}

/* Same shape, excluded base Name { RDN { CN = "A", OU = "B" } } (one
 * multi-valued RDN). Subjects: the same RDN with its two ATVs in the other
 * order, and { OU = "B", CN = "C" }. */
static const u8 nct_tbs_excl_mv[] = {
    0x30, 0x39, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0xa3, 0x2b, 0x30, 0x29, 0x30, 0x27, 0x06, 0x03, 0x55, 0x1d,
    0x1e, 0x04, 0x20, 0x30, 0x1e, 0xa1, 0x1c, 0x30, 0x1a, 0xa4, 0x18, 0x30,
    0x16, 0x31, 0x14, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x01,
    0x41, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x13, 0x01, 0x42,
};
static const u8 nct_name_mv_swap[] = {
    0x30, 0x16, 0x31, 0x14, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x13,
    0x01, 0x42, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x41,
};
static const u8 nct_name_mv_other[] = {
    0x30, 0x16, 0x31, 0x14, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x13,
    0x01, 0x42, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x43,
};
/* Name { RDN { SEQUENCE { NULL, "A" } } }: the ATV type is not an OID. */
static const u8 nct_name_bad_atv[] = {
    0x30, 0x09, 0x31, 0x07, 0x30, 0x05, 0x05, 0x00, 0x13, 0x01, 0x41,
};

/* X.501 RDN is a SET: an excluded multi-valued RDN matches its ATVs in
 * any order; a different value still falls outside. */
static void test_nc_excluded_dn_rdn_set_order_rejects(void) {
  wired_span tbs = wired_span_of(nct_tbs_excl_mv, sizeof(nct_tbs_excl_mv));
  CHECK(
      nct_admit_subject(
          tbs, wired_span_of(nct_name_mv_swap, sizeof(nct_name_mv_swap))) == 0);
  CHECK(
      nct_admit_subject(
          tbs, wired_span_of(nct_name_mv_other, sizeof(nct_name_mv_other))) ==
      1);
}

/* Permitted handling is unchanged: RDN ATVs compare in encoded order. */
static void test_nc_permitted_dn_rdn_set_order_rejects(void) {
  u8 tbs[sizeof(nct_tbs_excl_mv)];
  bytes_memcpy(tbs, nct_tbs_excl_mv, sizeof(tbs));
  tbs[29] = NC_PERMITTED_TAG;
  CHECK(
      nct_admit_subject(
          wired_span_of(tbs, sizeof(tbs)),
          wired_span_of(nct_name_mv_swap, sizeof(nct_name_mv_swap))) == 0);
}

/* A subject Name that does not parse cannot be shown outside an excluded
 * subtree, so it is rejected; a permitted subtree rejects it as before. */
static void test_nc_dn_malformed_subject_rejects(void) {
  wired_span bad = wired_span_of(nct_name_bad_atv, sizeof(nct_name_bad_atv));
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_excluded_a, sizeof(nct_tbs_excluded_a)), bad) ==
      0);
  CHECK(
      nct_admit_subject(
          wired_span_of(nct_tbs_permitted_a, sizeof(nct_tbs_permitted_a)),
          bad) == 0);
}

/* Child: subject { CN = "B" }, SAN { directoryName { CN = UTF8 "Zé" } }. */
static const u8 nct_child_san_dn_ze[] = {
    0x30, 0x39, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30, 0x0c,
    0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x42,
    0x05, 0x00, 0xa3, 0x1f, 0x30, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x1d,
    0x11, 0x04, 0x14, 0x30, 0x12, 0xa4, 0x10, 0x30, 0x0e, 0x31, 0x0c, 0x30,
    0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x03, 0x5a, 0xc3, 0xa9,
};

/* A SAN directoryName goes through the same excluded matcher as the
 * subject: "Zé" under an excluded "ZÉ" rejects, while the subject "B"
 * alone is outside it. */
static void test_nc_excluded_san_dn_non_ascii_rejects(void) {
  wired_span tbs =
      wired_span_of(nct_tbs_excl_ze_upper, sizeof(nct_tbs_excl_ze_upper));
  CHECK(
      nct_admit_subject(tbs, wired_span_of(nct_name_b, sizeof(nct_name_b))) ==
      1);
  CHECK(
      x509_name_constraints_admit(
          tbs, wired_span_of(
                   nct_child_san_dn_ze, sizeof(nct_child_san_dn_ze))) == 0);
}

#define NCX(a) wired_span_of(a, sizeof(a))

/* RFC 5280 4.1.2.4 Name shape: a Name or base that does not parse is
 * within an excluded subtree. Covers an ATV with a trailing element, an
 * RDN that is not a SET, an empty RDN (SET SIZE (1..MAX)), and a
 * malformed base. */
static void test_nc_excluded_dn_malformed_shapes(void) {
  static const u8 trailing[] = {0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03,
                                0x55, 0x04, 0x03, 0x13, 0x01, 0x41, 0x05, 0x00};
  static const u8 rdn_seq[]  = {0x30, 0x0c, 0x30, 0x0a, 0x30, 0x08, 0x06,
                                0x03, 0x55, 0x04, 0x03, 0x13, 0x01, 0x41};
  static const u8 empty_rdn[] = {0x30, 0x02, 0x31, 0x00};
  CHECK(x509_dn_within_excluded(NCX(nct_name_b), NCX(trailing)) == 1);
  CHECK(x509_dn_within_excluded(NCX(nct_name_b), NCX(rdn_seq)) == 1);
  CHECK(x509_dn_within_excluded(NCX(nct_name_b), NCX(empty_rdn)) == 1);
  CHECK(x509_dn_within_excluded(NCX(nct_name_bad_atv), NCX(nct_name_a)) == 1);
  CHECK(x509_dn_within_excluded(NCX(nct_name_b), NCX(nct_name_a)) == 0);
}

/* UniversalString values are undecided; an RDN that is a strict superset
 * or subset of the base RDN is a different RDN (X.501 SET equality). */
static void test_nc_excluded_dn_universal_and_superset(void) {
  static const u8 uni_a[] = {0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b,
                             0x06, 0x03, 0x55, 0x04, 0x03, 0x1c,
                             0x04, 0x00, 0x00, 0x00, 0x41};
  static const u8 uni_b[] = {0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b,
                             0x06, 0x03, 0x55, 0x04, 0x03, 0x1c,
                             0x04, 0x00, 0x00, 0x00, 0x42};
  CHECK(x509_dn_within_excluded(NCX(uni_a), NCX(uni_b)) == 1);
  CHECK(x509_dn_within_excluded(NCX(nct_name_a), NCX(nct_name_mv_swap)) == 0);
  CHECK(x509_dn_within_excluded(NCX(nct_name_mv_swap), NCX(nct_name_a)) == 0);
}

static const u8 nct_tbs_perm_dns[] = {
    0x30, 0x2c, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0xa3, 0x1e, 0x30, 0x1c, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x1d,
    0x1e, 0x04, 0x13, 0x30, 0x11, 0xa0, 0x0f, 0x30, 0x0d, 0x82, 0x0b, 0x65,
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_tbs_perm_dotdns[] = {
    0x30, 0x2d, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0xa3, 0x1f, 0x30, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x1d,
    0x1e, 0x04, 0x14, 0x30, 0x12, 0xa0, 0x10, 0x30, 0x0e, 0x82, 0x0c, 0x2e,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_tbs_excl_dns[] = {
    0x30, 0x30, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0x05, 0x00, 0xa3, 0x22, 0x30, 0x20, 0x30, 0x1e,
    0x06, 0x03, 0x55, 0x1d, 0x1e, 0x04, 0x17, 0x30, 0x15, 0xa1,
    0x13, 0x30, 0x11, 0x82, 0x0f, 0x62, 0x61, 0x64, 0x2e, 0x65,
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_tbs_perm_ip4[] = {
    0x30, 0x29, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05,
    0x00, 0x05, 0x00, 0xa3, 0x1b, 0x30, 0x19, 0x30, 0x17, 0x06, 0x03,
    0x55, 0x1d, 0x1e, 0x04, 0x10, 0x30, 0x0e, 0xa0, 0x0c, 0x30, 0x0a,
    0x87, 0x08, 0xc0, 0x00, 0x02, 0x00, 0xff, 0xff, 0xff, 0x00,
};

static const u8 nct_tbs_perm_ip6[] = {
    0x30, 0x41, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0xa3, 0x33, 0x30, 0x31, 0x30, 0x2f, 0x06, 0x03, 0x55, 0x1d,
    0x1e, 0x04, 0x28, 0x30, 0x26, 0xa0, 0x24, 0x30, 0x22, 0x87, 0x20, 0x20,
    0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static const u8 nct_tbs_perm_uri[] = {
    0x30, 0x2d, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0xa3, 0x1f, 0x30, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x1d,
    0x1e, 0x04, 0x14, 0x30, 0x12, 0xa0, 0x10, 0x30, 0x0e, 0x86, 0x0c, 0x2e,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_tbs_excl_uri[] = {
    0x30, 0x2b, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0xa3, 0x1d, 0x30, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x1d,
    0x1e, 0x04, 0x12, 0x30, 0x10, 0xa1, 0x0e, 0x30, 0x0c, 0x86, 0x0a, 0x2e,
    0x65, 0x76, 0x69, 0x6c, 0x2e, 0x74, 0x65, 0x73, 0x74,
};

static const u8 nct_child_san_evil[] = {
    0x30, 0x39, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30, 0x13,
    0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x08, 0x61,
    0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00, 0xa3, 0x18, 0x30,
    0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0d, 0x30, 0x0b,
    0x82, 0x09, 0x65, 0x76, 0x69, 0x6c, 0x2e, 0x74, 0x65, 0x73, 0x74,
};

static const u8 nct_child_san_sub[] = {
    0x30, 0x3d, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x08, 0x61, 0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00,
    0xa3, 0x1c, 0x30, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x11, 0x30, 0x0f, 0x82, 0x0d, 0x61, 0x2e, 0x65, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_child_san_apex[] = {
    0x30, 0x3b, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x08, 0x61, 0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00,
    0xa3, 0x1a, 0x30, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x0f, 0x30, 0x0d, 0x82, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_child_san_wildbad[] = {
    0x30, 0x41, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30, 0x13,
    0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x08, 0x61,
    0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00, 0xa3, 0x20, 0x30,
    0x1e, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x15, 0x30, 0x13,
    0x82, 0x11, 0x2a, 0x2e, 0x62, 0x61, 0x64, 0x2e, 0x65, 0x78, 0x61, 0x6d,
    0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_child_san_ip_in[] = {
    0x30, 0x34, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x08, 0x61, 0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00,
    0xa3, 0x13, 0x30, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x08, 0x30, 0x06, 0x87, 0x04, 0xc0, 0x00, 0x02, 0x07,
};

static const u8 nct_child_san_ip_out[] = {
    0x30, 0x34, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x08, 0x61, 0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00,
    0xa3, 0x13, 0x30, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x08, 0x30, 0x06, 0x87, 0x04, 0xc6, 0x33, 0x64, 0x01,
};

static const u8 nct_child_san_ip6_in[] = {
    0x30, 0x40, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x08, 0x61, 0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00,
    0xa3, 0x1f, 0x30, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x14, 0x30, 0x12, 0x87, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};

static const u8 nct_child_san_ip6_out[] = {
    0x30, 0x40, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x08, 0x61, 0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00,
    0xa3, 0x1f, 0x30, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x14, 0x30, 0x12, 0x87, 0x10, 0x20, 0x01, 0x0d, 0xb9, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};

static const u8 nct_child_san_uri[] = {
    0x30, 0x45, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30, 0x13,
    0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x08, 0x61,
    0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00, 0xa3, 0x24, 0x30,
    0x22, 0x30, 0x20, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x19, 0x30, 0x17,
    0x86, 0x15, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x61, 0x2e,
    0x65, 0x76, 0x69, 0x6c, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x2f, 0x78,
};

static const u8 nct_child_cn_evil[] = {
    0x30, 0x20, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30, 0x14,
    0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x09, 0x65,
    0x76, 0x69, 0x6c, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x05, 0x00,
};

static const u8 nct_child_cn_sub[] = {
    0x30, 0x24, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00,
    0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x13, 0x0d, 0x61, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x05, 0x00,
};

static const u8 nct_child_cn_plain[] = {
    0x30, 0x1e, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x12, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x07, 0x53, 0x6f, 0x6d, 0x65, 0x20, 0x43, 0x41, 0x05, 0x00,
};

/* No SAN; subject CN "2001:db9::1" (outside nct_tbs_perm_ip6). */
static const u8 nct_child_cn_ip6_out[] = {
    0x30, 0x22, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30, 0x16,
    0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0b, 0x32,
    0x30, 0x30, 0x31, 0x3a, 0x64, 0x62, 0x39, 0x3a, 0x3a, 0x31, 0x05, 0x00,
};

static const u8 nct_child_san_sub_cn_evil[] = {
    0x30, 0x3e, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x09, 0x65, 0x76, 0x69, 0x6c, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x05,
    0x00, 0xa3, 0x1c, 0x30, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x1d,
    0x11, 0x04, 0x11, 0x30, 0x0f, 0x82, 0x0d, 0x61, 0x2e, 0x65, 0x78,
    0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

static const u8 nct_child_san_notexample[] = {
    0x30, 0x3e, 0x05, 0x00, 0x05, 0x00, 0x30, 0x00, 0x05, 0x00, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x08, 0x61, 0x6e, 0x79, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x05, 0x00,
    0xa3, 0x1d, 0x30, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x12, 0x30, 0x10, 0x82, 0x0e, 0x6e, 0x6f, 0x74, 0x65, 0x78,
    0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
};

/* permittedSubtrees iPAddress base of 5 octets (neither 8 nor 32). */
static const u8 nct_tbs_perm_ip_short[] = {
    0x30, 0x26, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0x05, 0x00, 0xa3, 0x18, 0x30, 0x16, 0x30, 0x14,
    0x06, 0x03, 0x55, 0x1d, 0x1e, 0x04, 0x0d, 0x30, 0x0b, 0xa0,
    0x09, 0x30, 0x07, 0x87, 0x05, 0xc0, 0x00, 0x02, 0x00, 0xff,
};

/* excludedSubtrees iPAddress base of 4 octets (a bare address, no mask). */
static const u8 nct_tbs_excl_ip_nomask[] = {
    0x30, 0x25, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
    0x05, 0x00, 0x05, 0x00, 0xa3, 0x17, 0x30, 0x15, 0x30, 0x13,
    0x06, 0x03, 0x55, 0x1d, 0x1e, 0x04, 0x0c, 0x30, 0x0a, 0xa1,
    0x08, 0x30, 0x06, 0x87, 0x04, 0xc0, 0x00, 0x02, 0x00,
};

/* ---- x509_name_constraints_admit: dNSName / iPAddress / URI subtrees and
 * the CN fallback (RFC 5280 4.2.1.10, RFC 6125 6.4.4). Child tbs fixtures
 * carry a placeholder issuer/validity/spki and a real subject Name plus,
 * where noted, a SAN extension; issuer tbs fixtures are dummy6 ++ [3] like
 * the directoryName ones above. All generated and byte-verified with the
 * same Python DER builder, then cross-checked with openssl asn1parse. */

#define NCT(a) wired_span_of(a, sizeof(a))

/* RFC 5280 6.1.4 (g)(1): permitted dNSName example.com rejects a SAN
 * dNSName outside the subtree. */
static void test_ncsan_permitted_dns_outside_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_san_evil)) == 0);
}

/* A subdomain SAN falls within the permitted dNSName subtree. */
static void test_ncsan_permitted_dns_subdomain_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_san_sub)) == 1);
}

/* RFC 5280 4.2.1.10: the base itself ("zero labels added") is within. */
static void test_ncsan_permitted_dns_apex_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_san_apex)) == 1);
}

/* A leading-dot base covers subdomains... */
static void test_ncsan_permitted_dotdns_subdomain_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dotdns), NCT(nct_child_san_sub)) == 1);
}

/* ...but not the bare domain itself (subdomains-only form). */
static void test_ncsan_permitted_dotdns_apex_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dotdns), NCT(nct_child_san_apex)) == 0);
}

/* RFC 5280 6.1.4 (g)(2): excluded dNSName bad.example.com rejects a
 * wildcard SAN *.bad.example.com (the '*' label is literal bytes under
 * the constraint's suffix rule). */
static void test_ncsan_excluded_dns_wildcard_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_excl_dns), NCT(nct_child_san_wildbad)) == 0);
}

/* A SAN outside the excluded subtree is unaffected. */
static void test_ncsan_excluded_dns_unrelated_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_excl_dns), NCT(nct_child_san_sub)) == 1);
}

/* A dNSName subtree does not constrain an iPAddress SAN (other form). */
static void test_ncsan_excluded_dns_other_form_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_excl_dns), NCT(nct_child_san_ip_in)) == 1);
}

/* Permitted iPAddress 192.0.2.0/255.255.255.0 admits 192.0.2.7. */
static void test_ncsan_permitted_ip4_inside_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip4), NCT(nct_child_san_ip_in)) == 1);
}

/* ...and rejects 198.51.100.1. */
static void test_ncsan_permitted_ip4_outside_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip4), NCT(nct_child_san_ip_out)) == 0);
}

/* The 32-octet IPv6 subtree form: 2001:db8::/64 admits 2001:db8::1. */
static void test_ncsan_permitted_ip6_inside_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip6), NCT(nct_child_san_ip6_in)) == 1);
}

/* ...and rejects 2001:db9::1. */
static void test_ncsan_permitted_ip6_outside_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip6), NCT(nct_child_san_ip6_out)) == 0);
}

/* An IPv4-only permitted subtree covers no IPv6 SAN: fails closed. */
static void test_ncsan_permitted_ip_family_mismatch_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip4), NCT(nct_child_san_ip6_in)) == 0);
}

/* URI matching is unsupported: an excluded URI subtree together with a URI
 * SAN rejects outright (fail closed). */
static void test_ncsan_uri_excluded_with_uri_san_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_excl_uri), NCT(nct_child_san_uri)) == 0);
}

/* Same for a permitted URI subtree (the child's URI cannot be verified to
 * fall within it). */
static void test_ncsan_uri_permitted_with_uri_san_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_uri), NCT(nct_child_san_uri)) == 0);
}

/* A URI subtree does not constrain a child without any URI SAN. */
static void test_ncsan_uri_subtree_without_uri_san_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_excl_uri), NCT(nct_child_san_sub)) == 1);
}

/* RFC 6125 6.4.4 fallback: no SAN at all, DNS-shaped CN evil.test is
 * outside the permitted dNSName subtree. */
static void test_ncsan_cn_fallback_outside_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_cn_evil)) == 0);
}

/* No SAN, DNS-shaped CN a.example.com is within. */
static void test_ncsan_cn_fallback_inside_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_cn_sub)) == 1);
}

/* A non-DNS-shaped CN ("Some CA", contains a space) is not subject to
 * dNSName subtrees -- x509_san_matches would never match it as a host
 * either way. */
static void test_ncsan_cn_not_dns_shaped_ok(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_cn_plain)) == 1);
}

/* An IP-literal CN is not a name the iPAddress subtrees constrain, and it
 * cannot bypass them either: x509_san_matches gives an IP reference
 * identity no CN-ID fallback (RFC 9525 6.3), so the SAN-less leaf under
 * the permitted 2001:db8::/64 is admitted yet covers no address. */
static void test_ncsan_ip_cn_not_a_bypass(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip6), NCT(nct_child_cn_ip6_out)) == 1);
  CHECK(
      x509_san_matches(
          NCT(nct_child_cn_ip6_out),
          wired_span_of((const u8*)"2001:db9::1", 11)) == 0);
}

/* A SAN dNSName entry rules out the CN fallback (RFC 6125 6.4.4): the CN
 * is ignored when a dNSName entry exists, matching x509_san_matches. */
static void test_ncsan_san_present_cn_ignored(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_san_sub_cn_evil)) == 1);
}

/* No nameConstraints extension admits any child. */
static void test_ncsan_absent_extension_admits(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_no_ext), NCT(nct_child_san_evil)) == 1);
}

/* RFC 5280 4.2.1.10: subtree membership is by whole label -- the SAN
 * notexample.com shares the byte suffix "example.com" but is neither the
 * base example.com nor a subdomain of it, under either base spelling. */
static void test_ncsan_dns_label_boundary_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns), NCT(nct_child_san_notexample)) == 0);
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dotdns), NCT(nct_child_san_notexample)) == 0);
}

/* RFC 5280 4.2.1.10: an iPAddress base MUST be 8 or 32 octets; a 5-octet
 * permitted base covers nothing, so an IPv4 SAN under it is rejected. */
static void test_ncsan_ip_malformed_permitted_base_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip_short), NCT(nct_child_san_ip_in)) == 0);
}

/* A malformed (4-octet, mask-less) excluded base is an unusable
 * constraint: the extension is rejected outright (fail closed), even for a
 * child that presents no iPAddress SAN. */
static void test_ncsan_ip_malformed_excluded_base_rejects(void) {
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_excl_ip_nomask), NCT(nct_child_san_sub)) == 0);
}

/* ---- GeneralSubtree count bound (CVE-2024-34702 class). The tbs is built
 * at runtime: dummy6 ++ [3] { SEQ { Extension { nameConstraints, OCTET {
 * SEQ { [0] permittedSubtrees { n x GeneralSubtree dNSName "example.com" }
 * } } } } }. ---- */

/* GeneralSubtree { base dNSName "example.com" }. */
static const u8 nct_sub_example[] = {0x30, 0x0d, 0x82, 0x0b, 'e', 'x', 'a', 'm',
                                     'p',  'l',  'e',  '.',  'c', 'o', 'm'};
static const u8 nct_oid_nc_tlv[]  = {0x06, 0x03, 0x55, 0x1d, 0x1e};
static const u8 nct_dummy6[]      = {0x05, 0x00, 0x05, 0x00, 0x05, 0x00,
                                     0x05, 0x00, 0x05, 0x00, 0x05, 0x00};

/* Wrap in[0..n) in one TLV of tag into out; its total length. */
static usz nct_wrap(u8 tag, const u8* in, usz n, u8* out, usz cap) {
  wired_obuf o = obuf_of(out, cap);
  CHECK(selfcert_der_tlv(tag, wired_span_of(in, n), &o) == 1);
  return o.len;
}

#define NCT_BIG (X509_NC_SUBTREES_MAX * 16 + 64)
static u8 nct_big_a[NCT_BIG], nct_big_b[NCT_BIG];

/* Build the tbs with n permitted dNSName subtrees into nct_big_b. */
static wired_span nct_tbs_many(usz n) {
  usz k = 0;
  for (usz i = 0; i < n; i++) {
    for (usz j = 0; j < sizeof(nct_sub_example); j++) {
      nct_big_a[k++] = nct_sub_example[j];
    }
  }
  k = nct_wrap(0xa0, nct_big_a, k, nct_big_b, NCT_BIG);         /* [0] */
  k = nct_wrap(0x30, nct_big_b, k, nct_big_a, NCT_BIG);         /* NameConstr */
  k = nct_wrap(0x04, nct_big_a, k, nct_big_b + 5, NCT_BIG - 5); /* extnValue */
  for (usz j = 0; j < 5; j++) {
    nct_big_b[j] = nct_oid_nc_tlv[j];
  }
  k = nct_wrap(0x30, nct_big_b, k + 5, nct_big_a, NCT_BIG); /* Extension */
  k = nct_wrap(0x30, nct_big_a, k, nct_big_b, NCT_BIG);     /* SEQ OF Ext */
  k = nct_wrap(0xa3, nct_big_b, k, nct_big_a + 12, NCT_BIG - 12); /* [3] */
  for (usz j = 0; j < 12; j++) {
    nct_big_a[j] = nct_dummy6[j];
  }
  k = nct_wrap(0x30, nct_big_a, k + 12, nct_big_b, NCT_BIG); /* tbs */
  return wired_span_of(nct_big_b, k);
}

/* Exactly X509_NC_SUBTREES_MAX entries is within the bound: the child's
 * sub.example.com SAN is admitted by (every one of) them. */
static void test_ncsan_subtree_count_at_cap_ok(void) {
  wired_span tbs = nct_tbs_many(X509_NC_SUBTREES_MAX);
  CHECK(
      x509_name_constraints_admit(
          tbs, wired_span_of(nct_child_san_sub, sizeof(nct_child_san_sub))) ==
      1);
}

/* One entry over the bound rejects the child outright even though every
 * entry would admit it: the entry count multiplies per-name matching work
 * for every certificate below the issuer, so it fails closed. */
static void test_ncsan_subtree_count_over_cap_rejects(void) {
  wired_span tbs = nct_tbs_many(X509_NC_SUBTREES_MAX + 1);
  CHECK(
      x509_name_constraints_admit(
          tbs, wired_span_of(nct_child_san_sub, sizeof(nct_child_san_sub))) ==
      0);
  CHECK(
      nct_admit_subject(tbs, wired_span_of(nct_name_a, sizeof(nct_name_a))) ==
      0);
}

/* Copy n bytes of src into buf and overwrite one byte at off. */
static wired_span nct_mut(u8* buf, const u8* src, usz n, usz off, u8 v) {
  bytes_memcpy(buf, src, n);
  buf[off] = v;
  return wired_span_of(buf, n);
}

/* RFC 5280 4.2.1.10 / 6.1.3 (b): a child whose SAN extnValue is not a
 * GeneralNames SEQUENCE (san_sub[46]) or whose subject is not a Name
 * (san_sub[10]) fails closed under a nameConstraints issuer. */
static void test_ncsan_child_malformed_rejects(void) {
  u8 buf[sizeof(nct_child_san_sub)];
  CHECK(nct_child_san_sub[46] == 0x30 && nct_child_san_sub[10] == 0x30);
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip4),
          nct_mut(buf, nct_child_san_sub, sizeof(buf), 46, 0x31)) == 0);
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns),
          nct_mut(buf, nct_child_san_sub, sizeof(buf), 10, 0x31)) == 0);
}

/* RFC 6125 6.4.4: a SAN-less child whose subject has no commonName (the
 * "Some CA" attribute relabelled OU, cn_plain[20] 0x03 -> 0x0b) offers no
 * CN-ID, so the dNSName subtrees have nothing to constrain. */
static void test_ncsan_no_cn_no_fallback_ok(void) {
  u8 buf[sizeof(nct_child_cn_plain)];
  CHECK(nct_child_cn_plain[20] == 0x03);
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_dns),
          nct_mut(buf, nct_child_cn_plain, sizeof(buf), 20, 0x0b)) == 1);
}

/* RFC 5280 4.2.1.10: "Name forms that are not ... restricted by the
 * constraint" -- an rfc822Name SAN (san_sub[48] dNSName 0x82 -> [1] 0x81)
 * is not constrained by iPAddress subtrees. */
static void test_ncsan_other_form_unconstrained(void) {
  u8 buf[sizeof(nct_child_san_sub)];
  CHECK(nct_child_san_sub[48] == 0x82);
  CHECK(
      x509_name_constraints_admit(
          NCT(nct_tbs_perm_ip4),
          nct_mut(buf, nct_child_san_sub, sizeof(buf), 48, 0x81)) == 1);
}

/* RFC 5280 4.2: a critical nameConstraints whose value is not a SEQUENCE
 * (nc_root[306] 0x30 -> 0x31) cannot be processed. */
static void test_nc_critical_malformed_is_unprocessed(void) {
  u8   buf[sizeof(castore_nc_root_der)];
  x509 c;
  CHECK(castore_nc_root_der[306] == 0x30);
  CHECK(
      x509_parse(
          nct_mut(buf, castore_nc_root_der, sizeof(buf), 306, 0x31), &c) == 1);
  CHECK(x509_nc_unprocessed_critical(c.tbs) == 1);
}

/* RFC 5280 4.2.1.10: a zero-length dNSName base covers every name; a
 * GeneralSubtree with no base neither marks a form nor carries a bound. */
static void test_nc_empty_base_and_empty_subtree(void) {
  static const u8 name[]       = {'a', '.', 'b'};
  static const u8 empty_half[] = {0xa0, 0x02, 0x30, 0x00};
  int             any = 0, covered = 0;
  CHECK(x509_nc_dns_within(wired_span_of(name, 0), NCT(name)) == 1);
  x509_typed_fold(
      wired_span_of(name, 0), NC_DNSNAME_TAG, NCT(name), x509_nc_dns_within,
      &any, &covered);
  CHECK(any == 0 && covered == 0);
  CHECK(x509_nc_bounded(NCT(empty_half)) == 0);
}

void test_nameconstraints(void) {
  test_ncsan_child_malformed_rejects();
  test_ncsan_no_cn_no_fallback_ok();
  test_ncsan_other_form_unconstrained();
  test_nc_critical_malformed_is_unprocessed();
  test_nc_empty_base_and_empty_subtree();
  test_nc_absent_permits();
  test_nc_permitted_exact_match_ok();
  test_nc_permitted_child_ok();
  test_nc_permitted_unrelated_rejected();
  test_nc_excluded_match_rejected();
  test_nc_excluded_unrelated_ok();
  test_nc_excluded_dn_case_mismatch_rejects();
  test_nc_permitted_dn_case_mismatch_ok();
  test_nc_excluded_dn_non_ascii_case_rejects();
  test_nc_excluded_dn_non_ascii_unrelated_ok();
  test_nc_permitted_dn_non_ascii_case_rejects();
  test_nc_excluded_dn_rdn_set_order_rejects();
  test_nc_permitted_dn_rdn_set_order_rejects();
  test_nc_dn_malformed_subject_rejects();
  test_nc_excluded_san_dn_non_ascii_rejects();
  test_nc_excluded_dn_malformed_shapes();
  test_nc_excluded_dn_universal_and_superset();
  test_ncsan_permitted_dns_outside_rejects();
  test_ncsan_permitted_dns_subdomain_ok();
  test_ncsan_permitted_dns_apex_ok();
  test_ncsan_permitted_dotdns_subdomain_ok();
  test_ncsan_permitted_dotdns_apex_rejects();
  test_ncsan_excluded_dns_wildcard_rejects();
  test_ncsan_excluded_dns_unrelated_ok();
  test_ncsan_excluded_dns_other_form_ok();
  test_ncsan_permitted_ip4_inside_ok();
  test_ncsan_permitted_ip4_outside_rejects();
  test_ncsan_permitted_ip6_inside_ok();
  test_ncsan_permitted_ip6_outside_rejects();
  test_ncsan_permitted_ip_family_mismatch_rejects();
  test_ncsan_uri_excluded_with_uri_san_rejects();
  test_ncsan_uri_permitted_with_uri_san_rejects();
  test_ncsan_uri_subtree_without_uri_san_ok();
  test_ncsan_cn_fallback_outside_rejects();
  test_ncsan_cn_fallback_inside_ok();
  test_ncsan_cn_not_dns_shaped_ok();
  test_ncsan_ip_cn_not_a_bypass();
  test_ncsan_san_present_cn_ignored();
  test_ncsan_absent_extension_admits();
  test_ncsan_dns_label_boundary_rejects();
  test_ncsan_ip_malformed_permitted_base_rejects();
  test_ncsan_ip_malformed_excluded_base_rejects();
  test_ncsan_subtree_count_at_cap_ok();
  test_ncsan_subtree_count_over_cap_rejects();
}
