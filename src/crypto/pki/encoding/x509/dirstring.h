#ifndef X509_DIRSTRING_H
#define X509_DIRSTRING_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 5280 7.1 / RFC 4518. DirectoryString values are compared with RFC
 * 4518 string preparation and caseIgnoreMatch:
 *   - 2.1 transcode: UTF8String, BMPString (UCS-2), UniversalString (UCS-4)
 *     and the ASCII content of PrintableString, TeletexString, IA5String,
 *     VisibleString and NumericString;
 *   - 2.2 map: RFC 4518's map-to-nothing and map-to-SPACE lists, RFC 3454
 *     B.2 case folding;
 *   - 2.3 normalize: NFKC (Unicode 3.2, the RFC 3454 version);
 *   - 2.4 prohibit: RFC 3454 A.1, C.3, C.4, C.5, C.8 and U+FFFD;
 *   - 2.5 bidi: not checked (RFC 4518);
 *   - 2.6.1 insignificant space handling.
 * A value whose preparation fails (malformed UTF-8, a BMPString or
 * UniversalString of partial code units, a code unit past U+10FFFF, a
 * prohibited code point, a run of more than X509_DIRSTRING_MARK_RUN combining
 * marks, longer than X509_DIRSTRING_CAP) matches nothing, not even itself. A
 * value that is not decoded (8-bit content of an ASCII-based type,
 * TeletexString included, or a type that is no DirectoryString, compared
 * exactly per RFC 5280 7.1) matches only a value of the same tag with the same
 * bytes. */

/* Prepared code points per value. RFC 5280 Appendix A bounds attributes at
 * 255 characters at most (ub-emailaddress-length; ub-name 32768 is not
 * used by CAs); twice that leaves room for the decompositions. */
#define X509_DIRSTRING_CAP 512

/* Longest run of combining marks prepared: the UAX #15 Stream-Safe Text
 * Format bound (30 non-starters), so canonical reordering stays linear. */
#define X509_DIRSTRING_MARK_RUN 30

/* 1 if the two values (tag ta/tb, content octets a/b) are equal under the
 * rules above; 0 otherwise. */
int x509_dirstring_ci_equal(u8 ta, wired_span a, u8 tb, wired_span b);

/* 1 unless the two values are certainly different: equal above, or either
 * value's preparation failed or is not decoded and the pair is not
 * byte-identical. For an excludedSubtrees check, where an undecided
 * comparison must count as a match. */
int x509_dirstring_maybe_equal(u8 ta, wired_span a, u8 tb, wired_span b);

/* RFC 5280 7.1. 1 if Name a and Name b (each the Name SEQUENCE's TLV,
 * header included, as returned by x509_issuer/x509_subject) are
 * equal: same number of RDNs, each RDN pair has the same number of
 * AttributeTypeAndValue elements IN THE SAME ORDER, each pair's type OID is
 * byte-equal, and each pair's value is dirstring-ci-equal. RDN element
 * order within a SET has no defined canonical order in DER, so an RDN
 * containing multiple AttributeTypeAndValues emitted in a different
 * relative order by the two certificates compares unequal here (fails
 * closed towards the stricter byte-equal behavior of x509_dn_equal for
 * that rare multi-valued-RDN case, rather than implement full
 * unordered-SET matching). Returns 0 if either Name is malformed. */
int x509_dn_equal_ci(wired_span a, wired_span b);

/* RFC 5280 4.2.1.10 / 7.1. 1 if base's RDN sequence is a prefix, RDN for
 * RDN under the x509_dn_equal_ci rules above, of name's RDN sequence (both
 * Names header-included): base with k RDNs matches name's first k RDNs
 * ci-equal, name having k or more. This is directoryName subtree
 * membership: a nameConstraints base "stated identically to the encoding
 * used in the subject" (RFC 5280 4.2.1.10) still has to match a subject
 * whose DirectoryString values differ only by case/insignificant space, so
 * a byte-prefix compare would let such a subject escape an excludedSubtrees
 * entry. Returns 0 if either Name is malformed or base has more RDNs than
 * name. */
int x509_dn_prefix_ci(wired_span base, wired_span name);

/* RFC 5280 4.2.1.10 / RFC 4518. Like x509_dn_prefix_ci, but a value pair
 * this SDK cannot decide counts as equal: values compare with
 * x509_dirstring_maybe_equal. RDNs compare as
 * SETs (X.501): every ATV on each side has a same-type partner on the
 * other, in any order. Returns 1 if either
 * Name's outer SEQUENCE does not parse; deeper malformation is not checked
 * here (x509_dn_within_excluded does). Used for excludedSubtrees so an
 * undecided name is treated as excluded. */
int x509_dn_prefix_maybe(wired_span base, wired_span name);

#endif
