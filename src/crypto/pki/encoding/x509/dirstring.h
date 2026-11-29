#ifndef X509_DIRSTRING_H
#define X509_DIRSTRING_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 5280 4.1.2.4 / RFC 4518. DirectoryString string preparation +
 * caseIgnoreMatch, scoped to what a DN comparison needs:
 *   - ASCII case folding (RFC 4518 2.3's Map step, ASCII subset only --
 *     this SDK has no Unicode case-folding table, so this is not the full
 *     RFC 4518 algorithm for non-ASCII text);
 *   - leading/trailing whitespace trimmed and internal whitespace runs
 *     collapsed to one space (RFC 4518 2.6.1 Insignificant Space Handling,
 *     ASCII space only).
 * A DirectoryString value byte containing any octet >= 0x80 (part of a
 * multi-byte UTF-8/BMPString/UniversalString/TeletexString encoding this
 * SDK does not decode) makes the two values compare unequal unless they are
 * byte-identical -- this fails closed (rejects a match) rather than risk
 * mis-folding a multi-byte sequence into a false match. */

/* 1 if the two DirectoryString content octets (tag+length stripped, e.g. the
 * value of a PrintableString/UTF8String/IA5String/TeletexString/BMPString/
 * UniversalString TLV) are equal under the above rules; 0 otherwise. */
int x509_dirstring_ci_equal(wired_span a, wired_span b);

/* 1 unless the two values are certainly different under RFC 4518: they are
 * ci-equal above, or either holds an octet outside printable ASCII (which
 * the unimplemented Map/Normalize steps may rewrite) and the first
 * characters do not differ as printable ASCII. For an excludedSubtrees
 * check, where an undecided comparison must count as a match. */
int x509_dirstring_maybe_equal(wired_span a, wired_span b);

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
 * x509_dirstring_maybe_equal, and a BMPString or UniversalString value
 * (multi-octet code units) on either side is undecided. RDNs compare as
 * SETs (X.501): every ATV on each side has a same-type partner on the
 * other, in any order. Returns 1 if either
 * Name's outer SEQUENCE does not parse; deeper malformation is not checked
 * here (x509_dn_within_excluded does). Used for excludedSubtrees so an
 * undecided name is treated as excluded. */
int x509_dn_prefix_maybe(wired_span base, wired_span name);

#endif
