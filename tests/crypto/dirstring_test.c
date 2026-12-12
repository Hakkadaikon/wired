#include "crypto/pki/encoding/x509/dirstring.h"

#include "common/bytes/util/bytes.h"
#include "test.h"

#define DST_SPAN(a) wired_span_of(a, sizeof(a))
#define DST_UTF8 0x0c
#define DST_T61 0x14
#define DST_UNIVERSAL 0x1c
#define DST_BMP 0x1e
/* Both values UTF8String. */
#define DST_EQ(a, b) \
  x509_dirstring_ci_equal(DST_UTF8, DST_SPAN(a), DST_UTF8, DST_SPAN(b))
#define DST_MAYBE(a, b) \
  x509_dirstring_maybe_equal(DST_UTF8, DST_SPAN(a), DST_UTF8, DST_SPAN(b))

/* --- x509_dirstring_ci_equal: raw DirectoryString content octets --- */

static const u8 dst_hello[]        = {'H', 'e', 'l', 'l', 'o'};
static const u8 dst_hello_lower[]  = {'h', 'e', 'l', 'l', 'o'};
static const u8 dst_world[]        = {'W', 'o', 'r', 'l', 'd'};
static const u8 dst_internal_ws[]  = {'A', ' ', ' ', 'B'};      /* "A  B" */
static const u8 dst_internal_one[] = {'A', ' ', 'B'};           /* "A B" */
static const u8 dst_padded[]       = {' ', ' ', 'A', 'B', ' '}; /* "  AB " */
static const u8 dst_bare[]         = {'A', 'B'};
static const u8 dst_non_ascii_a[]  = {0xc3, 0xa9}; /* U+00E9 UTF-8 */
static const u8 dst_non_ascii_b[]  = {0xc3, 0xa9}; /* identical bytes */
static const u8 dst_non_ascii_c[]  = {0xc3, 0xa8}; /* differs */

/* RFC 4518 2.3 (ASCII scope): differing case compares equal. */
static void test_dirstring_case_insensitive(void) {
  CHECK(DST_EQ(dst_hello, dst_hello_lower) == 1);
}

/* Genuinely different content does not match. */
static void test_dirstring_different_rejects(void) {
  CHECK(DST_EQ(dst_hello, dst_world) == 0);
}

/* RFC 4518 2.6.1: an internal run of 2+ spaces collapses to one space, so
 * "A  B" == "A B". */
static void test_dirstring_internal_space_collapses(void) {
  CHECK(DST_EQ(dst_internal_ws, dst_internal_one) == 1);
}

/* RFC 4518 2.6.1: leading/trailing spaces are insignificant, so "  AB " ==
 * "AB". */
static void test_dirstring_leading_trailing_trimmed(void) {
  CHECK(DST_EQ(dst_padded, dst_bare) == 1);
}

/* Non-ASCII content this SDK does not case-fold falls back to byte-exact
 * comparison: identical bytes still match. */
static void test_dirstring_non_ascii_identical_matches(void) {
  CHECK(DST_EQ(dst_non_ascii_a, dst_non_ascii_b) == 1);
}

/* Non-ASCII content that actually differs is rejected (fails closed, no
 * folding attempted). */
static void test_dirstring_non_ascii_different_rejects(void) {
  CHECK(DST_EQ(dst_non_ascii_a, dst_non_ascii_c) == 0);
}

/* --- x509_dn_equal_ci: full Name comparison --- */

/* Name { RDN { commonName = "Example CA" } }. */
static const u8 dst_n1[] = {
    0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x0a, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x41,
};

/* Same DN, lowercased commonName value. */
static const u8 dst_n2[] = {
    0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x0a, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x63, 0x61,
};

/* Same DN, "Example  CA" (double internal space). */
static const u8 dst_n3[] = {
    0x30, 0x16, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x0b, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x20, 0x43, 0x41,
};

/* Same DN, "  Example CA  " (leading/trailing spaces). */
static const u8 dst_n4[] = {
    0x30, 0x19, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0e, 0x20, 0x20, 0x45, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x41, 0x20, 0x20,
};

/* Different commonName value entirely: "Different CA". */
static const u8 dst_n5[] = {
    0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0c, 0x44, 0x69, 0x66, 0x66, 0x65,
    0x72, 0x65, 0x6e, 0x74, 0x20, 0x43, 0x41,
};

/* Same value "Example CA" but attribute type is organizationalUnitName, not
 * commonName. */
static const u8 dst_n6[] = {
    0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c,
    0x0a, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x41,
};

/* Name { RDN { commonName = "Example CA", OU = "Eng" } } -- a second ATV in
 * the same (multi-valued) RDN. */
static const u8 dst_n7[] = {
    0x30, 0x21, 0x31, 0x1f, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x0a, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x41, 0x30,
    0x0a, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c, 0x03, 0x45, 0x6e, 0x67,
};

/* Name { RDN { commonName = "Example CA" }, RDN { OU = "Eng" } } -- the same
 * attributes as dst_n7 but split across two RDNs instead of one. */
static const u8 dst_n8[] = {
    0x30, 0x23, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x0a, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x20, 0x43, 0x41, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55,
    0x04, 0x0b, 0x0c, 0x03, 0x45, 0x6e, 0x67,
};

/* RFC 5280 7.1: DN comparison is caseIgnoreMatch -- differing case in a
 * commonName value still matches. */
static void test_dn_ci_case_insensitive(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n1, sizeof(dst_n1)),
          wired_span_of(dst_n2, sizeof(dst_n2))) == 1);
}

/* Internal whitespace run collapses within a DN's attribute value too. */
static void test_dn_ci_internal_space_collapses(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n1, sizeof(dst_n1)),
          wired_span_of(dst_n3, sizeof(dst_n3))) == 1);
}

/* Leading/trailing whitespace trimmed within a DN's attribute value too. */
static void test_dn_ci_leading_trailing_trimmed(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n1, sizeof(dst_n1)),
          wired_span_of(dst_n4, sizeof(dst_n4))) == 1);
}

/* A genuinely different commonName value does not match. */
static void test_dn_ci_different_value_rejects(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n1, sizeof(dst_n1)),
          wired_span_of(dst_n5, sizeof(dst_n5))) == 0);
}

/* Same string value under a different attribute type OID does not match. */
static void test_dn_ci_different_type_rejects(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n1, sizeof(dst_n1)),
          wired_span_of(dst_n6, sizeof(dst_n6))) == 0);
}

/* A DN with an extra attribute in its (multi-valued) RDN does not match a
 * DN missing that attribute. */
static void test_dn_ci_extra_attribute_rejects(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n1, sizeof(dst_n1)),
          wired_span_of(dst_n7, sizeof(dst_n7))) == 0);
}

/* The same two attributes encoded as one multi-valued RDN vs. two separate
 * RDNs do not match (this SDK does not fold RDN grouping differences). */
static void test_dn_ci_rdn_grouping_rejects(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n7, sizeof(dst_n7)),
          wired_span_of(dst_n8, sizeof(dst_n8))) == 0);
}

/* A DN compares equal to itself. */
static void test_dn_ci_reflexive(void) {
  CHECK(
      x509_dn_equal_ci(
          wired_span_of(dst_n1, sizeof(dst_n1)),
          wired_span_of(dst_n1, sizeof(dst_n1))) == 1);
}

/* RFC 4518 2.6: a string that is a strict prefix of the other is unequal,
 * on both the case-folding and the byte-exact (non-ASCII) path. */
static void test_dirstring_prefix_rejects(void) {
  static const u8 hell[] = {'H', 'e', 'l', 'l'};
  CHECK(DST_EQ(dst_hello, hell) == 0);
  CHECK(
      x509_dirstring_ci_equal(
          DST_UTF8, DST_SPAN(dst_non_ascii_a), DST_UTF8,
          wired_span_of(dst_non_ascii_a, sizeof(dst_non_ascii_a) - 1)) == 0);
}

/* X.501 Name / RFC 5280 4.1.2.4: a Name that is not a SEQUENCE, and an
 * AttributeTypeAndValue whose type is not an OID (NULL here), compare
 * unequal even to themselves; both under equality and under prefix. */
static void test_dn_ci_malformed_rejects(void) {
  static const u8 set[]    = {0x31, 0x00};
  static const u8 empty[]  = {0x30, 0x00};
  static const u8 no_oid[] = {0x30, 0x06, 0x31, 0x04, 0x30, 0x02, 0x05, 0x00};
  CHECK(x509_dn_equal_ci(DST_SPAN(set), DST_SPAN(empty)) == 0);
  CHECK(x509_dn_prefix_ci(DST_SPAN(set), DST_SPAN(empty)) == 0);
  CHECK(x509_dn_equal_ci(DST_SPAN(no_oid), DST_SPAN(no_oid)) == 0);
}

/* RFC 5280 4.2.1.10 directoryName prefix: a base with an RDN the name lacks
 * is not a prefix, nor is a base whose RDN overruns its Name. */
static void test_dn_prefix_short_or_overrun_rejects(void) {
  static const u8 one_rdn[] = {0x30, 0x02, 0x31, 0x00};
  static const u8 overrun[] = {0x30, 0x02, 0x31, 0x05};
  static const u8 empty[]   = {0x30, 0x00};
  CHECK(x509_dn_prefix_ci(DST_SPAN(one_rdn), DST_SPAN(empty)) == 0);
  CHECK(x509_dn_prefix_ci(DST_SPAN(overrun), DST_SPAN(one_rdn)) == 0);
  CHECK(x509_dn_prefix_ci(DST_SPAN(one_rdn), DST_SPAN(one_rdn)) == 1);
}

/* With RFC 4518 preparation every decodable pair is decided: the control
 * 0x01 maps to nothing (2.2), e-acute and e-grave stay different. */
static void test_dirstring_maybe_equal(void) {
  static const u8 ctl_a[]    = {0x01, 'A'}; /* RFC 4518 2.2 maps 0x01 away */
  static const u8 a[]        = {'a'};
  static const u8 b_e[]      = {'B', 0xc3, 0xa9};
  static const u8 sp_b_e[]   = {' ', 'B', 0xc3, 0xa9}; /* leading space */
  static const u8 sp_ctl_a[] = {' ', 0x01, 'A'};
  CHECK(DST_MAYBE(ctl_a, a) == 1);
  CHECK(DST_MAYBE(dst_non_ascii_a, dst_non_ascii_c) == 0);
  CHECK(DST_MAYBE(b_e, a) == 0);
  CHECK(DST_MAYBE(sp_b_e, a) == 0);
  CHECK(DST_MAYBE(sp_ctl_a, a) == 1);
  CHECK(DST_MAYBE(dst_hello, a) == 0);
  CHECK(DST_MAYBE(dst_hello, dst_hello_lower) == 1);
}

/* CN = BMPString U+2160 vs U+2170: RFC 3454 B.2 folds U+2160 to U+2170 and
 * NFKC takes both to "i", so the pair is equal and decided. */
static void test_dn_prefix_maybe_bmp(void) {
  static const u8 upper[] = {0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03,
                             0x55, 0x04, 0x03, 0x1e, 0x02, 0x21, 0x60};
  static const u8 lower[] = {0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03,
                             0x55, 0x04, 0x03, 0x1e, 0x02, 0x21, 0x70};
  CHECK(x509_dn_prefix_ci(DST_SPAN(upper), DST_SPAN(lower)) == 1);
  CHECK(x509_dn_prefix_maybe(DST_SPAN(upper), DST_SPAN(lower)) == 1);
  CHECK(x509_dn_prefix_maybe(DST_SPAN(dst_n1), DST_SPAN(dst_n6)) == 0);
  CHECK(x509_dn_prefix_maybe(DST_SPAN(dst_n1), DST_SPAN(dst_n5)) == 0);
}

/* --- RFC 4518 string preparation (RFC 5280 7.1) --- */

/* 2.2 case fold beyond ASCII: UTF8 "\u00c4BC" equals "\u00e4bc". */
static void test_dirstring_prep_non_ascii_case(void) {
  static const u8 upper[] = {0xc3, 0x84, 'B', 'C'};
  static const u8 lower[] = {0xc3, 0xa4, 'b', 'c'};
  CHECK(DST_EQ(upper, lower) == 1);
}

/* 2.1 transcode: UTF8String, BMPString (UCS-2 BE) and UniversalString
 * (UCS-4 BE) of the same text. */
static void test_dirstring_prep_utf8_vs_bmp(void) {
  static const u8 utf8[] = {0xc3, 0xa4, 'b', 'c'};
  static const u8 bmp[]  = {0x00, 0xc4, 0x00, 'B', 0x00, 'C'};
  static const u8 bmp2[] = {0x00, 0xc4, 0x00, 'B', 0x00, 'D'};
  static const u8 ucs4[] = {0, 0, 0, 0xc4, 0, 0, 0, 'B', 0, 0, 0, 'C'};
  CHECK(
      x509_dirstring_ci_equal(
          DST_UTF8, DST_SPAN(utf8), DST_UNIVERSAL, DST_SPAN(ucs4)) == 1);
  CHECK(
      x509_dirstring_ci_equal(
          DST_UTF8, DST_SPAN(utf8), DST_BMP, DST_SPAN(bmp)) == 1);
  CHECK(
      x509_dirstring_ci_equal(
          DST_UTF8, DST_SPAN(utf8), DST_BMP, DST_SPAN(bmp2)) == 0);
}

/* 2.3 NFKC: the U+FB01 ligature equals "fi"; composed U+00E9 equals
 * e + U+0301; marks of different classes compare in canonical order; a
 * Hangul syllable equals its conjoining jamo. */
static void test_dirstring_prep_nfkc(void) {
  static const u8 lig[]   = {0xef, 0xac, 0x81};
  static const u8 fi[]    = {'F', 'I'};
  static const u8 comp[]  = {0xc3, 0xa9};
  static const u8 decmp[] = {'e', 0xcc, 0x81};
  static const u8 ord1[]  = {'a', 0xcc, 0x81, 0xcc, 0xa3}; /* 0301 0323 */
  static const u8 ord2[]  = {'a', 0xcc, 0xa3, 0xcc, 0x81}; /* 0323 0301 */
  static const u8 ga[]    = {0xea, 0xb0, 0x80};            /* U+AC00 */
  static const u8 jamo[]  = {0xe1, 0x84, 0x80, 0xe1, 0x85, 0xa1};
  CHECK(DST_EQ(lig, fi) == 1);
  CHECK(DST_EQ(comp, decmp) == 1);
  CHECK(DST_EQ(ord1, ord2) == 1);
  CHECK(DST_EQ(ga, jamo) == 1);
}

/* 2.2 map to nothing: a soft hyphen U+00AD is ignored. */
static void test_dirstring_prep_soft_hyphen(void) {
  static const u8 shy[] = {'a', 0xc2, 0xad, 'b'};
  static const u8 ab[]  = {'a', 'b'};
  CHECK(DST_EQ(shy, ab) == 1);
}

/* 2.6.1: leading, trailing and inner space runs; U+00A0 maps to SPACE
 * (2.2); an all-space value equals the empty one; SPACE followed by a
 * combining mark (U+00A8 -> 0020 0308) is not a space. */
static void test_dirstring_prep_spaces(void) {
  static const u8 padded[] = {' ', ' ', 'a', ' ', ' ', ' ', 'b', ' ', ' '};
  static const u8 one[]    = {'a', ' ', 'b'};
  static const u8 nbsp[]   = {'a', 0xc2, 0xa0, 'b'};
  static const u8 ab[]     = {'a', 'b'};
  static const u8 blank[]  = {' ', ' ', ' '};
  static const u8 diaer[]  = {0xc2, 0xa8};
  static const u8 mark[]   = {0xcc, 0x88};
  CHECK(DST_EQ(padded, one) == 1);
  CHECK(DST_EQ(nbsp, one) == 1);
  CHECK(DST_EQ(one, ab) == 0);
  CHECK(
      x509_dirstring_ci_equal(
          DST_UTF8, DST_SPAN(blank), DST_UTF8, wired_span_of(blank, 0)) == 1);
  CHECK(DST_EQ(diaer, mark) == 0);
}

/* 2.4: a prohibited code point (U+FFFD, unassigned U+0378) fails the
 * preparation, so the pair never matches -- not even itself -- and is
 * undecided for an exclusion check. */
static void test_dirstring_prep_prohibited(void) {
  static const u8 repl[] = {'a', 0xef, 0xbf, 0xbd};
  static const u8 unas[] = {'a', 0xcd, 0xb8};
  static const u8 a[]    = {'a'};
  CHECK(DST_EQ(repl, a) == 0);
  CHECK(DST_EQ(repl, repl) == 0);
  CHECK(DST_EQ(unas, unas) == 0);
  CHECK(DST_MAYBE(repl, a) == 1);
}

/* A value whose prepared form exceeds X509_DIRSTRING_CAP code points fails
 * closed; exactly the cap still compares. */
static void test_dirstring_prep_overflow(void) {
  static u8 up[X509_DIRSTRING_CAP + 1];
  static u8 lo[X509_DIRSTRING_CAP + 1];
  bytes_memset(up, 'A', sizeof(up));
  bytes_memset(lo, 'a', sizeof(lo));
  CHECK(DST_EQ(up, lo) == 0);
  CHECK(DST_MAYBE(up, lo) == 1);
  CHECK(
      x509_dirstring_ci_equal(
          DST_UTF8, wired_span_of(up, X509_DIRSTRING_CAP), DST_UTF8,
          wired_span_of(lo, X509_DIRSTRING_CAP)) == 1);
}

/* Malformed UTF-8 (truncated, overlong), an odd-length BMPString, a
 * UniversalString of partial code units or past U+10FFFF never match, not
 * even themselves. */
static void test_dirstring_prep_malformed(void) {
  static const u8 trunc[]  = {'a', 0xc3};
  static const u8 over[]   = {0xc1, 0x81};
  static const u8 odd[]    = {0x00, 'A', 0x00};
  static const u8 part[]   = {0x00, 0x00, 'A'};
  static const u8 beyond[] = {0x00, 0x11, 0x00, 0x00}; /* > U+10FFFF */
  static const u8 a[]      = {'A'};
  CHECK(
      x509_dirstring_ci_equal(
          DST_UNIVERSAL, DST_SPAN(part), DST_UNIVERSAL, DST_SPAN(part)) == 0);
  CHECK(
      x509_dirstring_ci_equal(
          DST_UNIVERSAL, DST_SPAN(beyond), DST_UNIVERSAL, DST_SPAN(beyond)) ==
      0);
  CHECK(DST_EQ(trunc, trunc) == 0);
  CHECK(DST_EQ(over, a) == 0);
  CHECK(DST_EQ(over, over) == 0);
  CHECK(
      x509_dirstring_ci_equal(DST_BMP, DST_SPAN(odd), DST_BMP, DST_SPAN(odd)) ==
      0);
}

/* TeletexString: ASCII content is prepared like any other string; 8-bit
 * content is not decoded and matches only byte-identical (undecided
 * otherwise). */
static void test_dirstring_prep_t61(void) {
  static const u8 abc[] = {'A', 'B', 'C'};
  static const u8 low[] = {'a', 'b', 'c'};
  static const u8 hi1[] = {0xc2, 'a'};
  static const u8 hi2[] = {0xc3, 'a'};
  CHECK(
      x509_dirstring_ci_equal(
          DST_T61, DST_SPAN(abc), DST_UTF8, DST_SPAN(low)) == 1);
  CHECK(
      x509_dirstring_ci_equal(DST_T61, DST_SPAN(hi1), DST_T61, DST_SPAN(hi1)) ==
      1);
  CHECK(
      x509_dirstring_ci_equal(DST_T61, DST_SPAN(hi1), DST_T61, DST_SPAN(hi2)) ==
      0);
  CHECK(
      x509_dirstring_maybe_equal(
          DST_T61, DST_SPAN(hi1), DST_T61, DST_SPAN(hi2)) == 1);
}

/* A UniversalString code unit 0xffffffff is no code point: the value
 * fails, so it never matches (not even itself) and is undecided against
 * "A". */
static void test_dirstring_prep_ucs4_max_unit(void) {
  static const u8 bad[] = {0, 0, 0, 'A', 0xff, 0xff, 0xff, 0xff};
  static const u8 a[]   = {'A'};
  CHECK(
      x509_dirstring_ci_equal(
          DST_UNIVERSAL, DST_SPAN(bad), DST_UTF8, DST_SPAN(a)) == 0);
  CHECK(
      x509_dirstring_ci_equal(
          DST_UNIVERSAL, DST_SPAN(bad), DST_UNIVERSAL, DST_SPAN(bad)) == 0);
  CHECK(
      x509_dirstring_maybe_equal(
          DST_UNIVERSAL, DST_SPAN(bad), DST_UTF8, DST_SPAN(a)) == 1);
}

/* An undecoded value matches byte-identical only under the same tag:
 * TeletexString C3 A9 is not UTF8String U+00E9. */
static void test_dirstring_prep_opaque_needs_same_tag(void) {
  static const u8 e[] = {0xc3, 0xa9};
  CHECK(
      x509_dirstring_ci_equal(DST_T61, DST_SPAN(e), DST_UTF8, DST_SPAN(e)) ==
      0);
}

/* A tag that is no DirectoryString type (OCTET STRING) is not prepared,
 * even with ASCII content. */
static void test_dirstring_prep_non_string_tag(void) {
  static const u8 abc[] = {'A', 'B', 'C'};
  static const u8 low[] = {'a', 'b', 'c'};
  CHECK(
      x509_dirstring_ci_equal(0x04, DST_SPAN(abc), DST_UTF8, DST_SPAN(low)) ==
      0);
}

/* RFC 5280 7.1 prepares DirectoryString only: a value of another type (BIT
 * STRING here, e.g. x500UniqueIdentifier) matches the same tag with the
 * same bytes, so a CA with such an attribute still chains. */
static void test_dirstring_non_string_identical_matches(void) {
  static const u8 bits[] = {0x00, 0xa5, 0x5a};
  static const u8 diff[] = {0x00, 0xa5, 0x5b};
  CHECK(
      x509_dirstring_ci_equal(0x03, DST_SPAN(bits), 0x03, DST_SPAN(bits)) == 1);
  CHECK(
      x509_dirstring_ci_equal(0x03, DST_SPAN(bits), 0x03, DST_SPAN(diff)) == 0);
  CHECK(
      x509_dirstring_maybe_equal(0x03, DST_SPAN(bits), 0x03, DST_SPAN(diff)) ==
      1);
}

/* A run of more than X509_DIRSTRING_MARK_RUN combining marks fails closed;
 * exactly the cap still compares. */
static void test_dirstring_prep_mark_run_cap(void) {
  static u8 run[1 + 2 * (X509_DIRSTRING_MARK_RUN + 1)];
  run[0] = 'a';
  for (usz i = 0; i <= X509_DIRSTRING_MARK_RUN; i++) {
    run[1 + 2 * i] = 0xcc;
    run[2 + 2 * i] = 0x81; /* U+0301 */
  }
  wired_span cap  = wired_span_of(run, sizeof(run) - 2);
  wired_span over = DST_SPAN(run);
  CHECK(x509_dirstring_ci_equal(DST_UTF8, cap, DST_UTF8, cap) == 1);
  CHECK(x509_dirstring_ci_equal(DST_UTF8, over, DST_UTF8, over) == 0);
}

/* U+0340/U+0341 are in RFC 3454 C.8 but decompose (2.3) to U+0300/U+0301
 * before the prohibit step (2.4), so they match their decomposition. */
static void test_dirstring_prep_0340_decomposes(void) {
  static const u8 a340[] = {'a', 0xcd, 0x80};
  static const u8 a300[] = {'a', 0xcc, 0x80};
  static const u8 a341[] = {'a', 0xcd, 0x81};
  static const u8 a301[] = {'a', 0xcc, 0x81};
  CHECK(DST_EQ(a340, a300) == 1);
  CHECK(DST_EQ(a341, a301) == 1);
}

void test_dirstring(void) {
  test_dirstring_prep_ucs4_max_unit();
  test_dirstring_prep_opaque_needs_same_tag();
  test_dirstring_prep_non_string_tag();
  test_dirstring_non_string_identical_matches();
  test_dirstring_prep_mark_run_cap();
  test_dirstring_prep_0340_decomposes();
  test_dirstring_prep_non_ascii_case();
  test_dirstring_prep_utf8_vs_bmp();
  test_dirstring_prep_nfkc();
  test_dirstring_prep_soft_hyphen();
  test_dirstring_prep_spaces();
  test_dirstring_prep_prohibited();
  test_dirstring_prep_overflow();
  test_dirstring_prep_malformed();
  test_dirstring_prep_t61();
  test_dirstring_maybe_equal();
  test_dn_prefix_maybe_bmp();
  test_dirstring_prefix_rejects();
  test_dn_ci_malformed_rejects();
  test_dn_prefix_short_or_overrun_rejects();
  test_dirstring_case_insensitive();
  test_dirstring_different_rejects();
  test_dirstring_internal_space_collapses();
  test_dirstring_leading_trailing_trimmed();
  test_dirstring_non_ascii_identical_matches();
  test_dirstring_non_ascii_different_rejects();
  test_dn_ci_case_insensitive();
  test_dn_ci_internal_space_collapses();
  test_dn_ci_leading_trailing_trimmed();
  test_dn_ci_different_value_rejects();
  test_dn_ci_different_type_rejects();
  test_dn_ci_extra_attribute_rejects();
  test_dn_ci_rdn_grouping_rejects();
  test_dn_ci_reflexive();
}
