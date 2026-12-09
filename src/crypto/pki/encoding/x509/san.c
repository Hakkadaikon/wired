/* RFC 5280 4.2.1.6. GeneralName dNSName is [2] IMPLICIT IA5String. */

/* RFC 5280 4.2.1.6. GeneralName iPAddress is [7] IMPLICIT OCTET STRING. */

/* An IPv4 address in its 4-octet form. */

#include "crypto/pki/encoding/x509/san_impl.h"

static int dns_eq(wired_span a, wired_span b);
static int wildcard_prefix(wired_span entry);
static int is_wildcard(wired_span entry);
static int wildcard_applicable(wired_span entry, usz hdot, usz host_n);
static int wildcard_match(wired_span entry, wired_span host);

/* id-ce-subjectAltName = 2.5.29.17 */
const u8 oid_san[] = {0x55, 0x1d, 0x11};

/* RFC 9525 6.3: DNS label comparison is ASCII case-insensitive. */
static int dns_eq(wired_span a, wired_span b) { return ascii_dns_eq(a, b); }

/* entry starts with the left-most label "*" and has a remainder. */
static int wildcard_prefix(wired_span entry) {
  return entry.n > 2 && entry.p[0] == '*' && entry.p[1] == '.';
}

/* RFC 9525 6.3 rules 1-2: exactly one '*', as the complete left-most
 * label -- no partial wildcard ("f*o", "*foo", "foo*"), none elsewhere. */
static int is_wildcard(wired_span entry) {
  return wildcard_prefix(entry) && bytes_find(entry, 2, '*') == entry.n;
}

/* entry is a wildcard and host has a non-empty left-most label followed by
 * a remainder for the wildcard to stand in front of. */
static int wildcard_applicable(wired_span entry, usz hdot, usz host_n) {
  return is_wildcard(entry) && hdot != 0 && hdot < host_n;
}

/* RFC 9525 6.3: "*" matches exactly the host's left-most label, so the
 * remainders (from the first '.' on) must be equal -- never across labels. */
static int wildcard_match(wired_span entry, wired_span host) {
  usz hdot = bytes_find(host, 0, '.');
  if (!wildcard_applicable(entry, hdot, host.n)) {
    return 0;
  }
  return dns_eq(
      wired_span_of(entry.p + 1, entry.n - 1),
      wired_span_of(host.p + hdot, host.n - hdot));
}

/* One GeneralName dNSName entry matches the hostname. RFC 9525 6.3: an
 * entry holding a '*' that is not a valid wildcard is ignored, so it never
 * falls back to an exact comparison either. */
int x509_entry_matches(wired_span e, wired_span host) {
  if (bytes_find(e, 0, '*') == e.n) {
    return dns_eq(e, host);
  }
  return wildcard_match(e, host);
}
