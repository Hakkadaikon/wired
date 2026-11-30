#include "crypto/pki/encoding/x509/san_impl.h"

static int  ip_entry_matches(wired_span e, wired_span want);
static void names_match_one(
    u8 tag, wired_span e, wired_span host, int* found_id, int* match);

/* RFC 9525 6.3: one GeneralName iPAddress entry (raw octets, 4 for IPv4,
 * 16 for IPv6 per RFC 5280 4.2.1.6) equals the parsed reference identity
 * octet for octet; a length mismatch never matches. */
static int ip_entry_matches(wired_span e, wired_span want) {
  return e.n == want.n && ct_diffn(e.p, want.p, want.n) == 0;
}

/* RFC 5280 4.2.1.6. The GeneralNames SEQUENCE value inside the extnValue. */
int san_names(wired_span tbs, wired_span* names) {
  wired_span san;
  if (!x509_find_ext(tbs, wired_span_of(oid_san, sizeof(oid_san)), &san)) {
    return 0;
  }
  return der_seq(san, names);
}

/* One GeneralNames element: if it is a DNS-ID, URI-ID or SRV-ID, records
 * that (*found_id = 1); a dNSName also folds its match outcome into
 * *match. */
static void names_match_one(
    u8 tag, wired_span e, wired_span host, int* found_id, int* match) {
  *found_id |= san_presented_id(tag, e);
  if (tag != SAN_DNSNAME_TAG) {
    return;
  }
  if (x509_entry_matches(e, host)) {
    *match = 1;
  }
}

/* RFC 5280 4.2.1.6 / RFC 6125 6.4.4: scan the GeneralNames. found_id is
 * set to 1 if any DNS-ID, URI-ID or SRV-ID is present at all (regardless of
 * match) -- that alone rules out the RFC 6125 6.4.4 CN-ID fallback, matched
 * entries or not. Returns 1 on a matching dNSName. */
int x509_names_match(wired_span gn, wired_span host, int* found_id) {
  derseq     names;
  u8         tag;
  wired_span e;
  int        match = 0;
  derseq_init(&names, gn);
  while (derseq_next(&names, &tag, &e)) {
    names_match_one(tag, e, host, found_id, &match);
  }
  return match;
}

/* One GeneralNames element is an iPAddress entry matching want. */
int x509_ip_names_one(u8 tag, wired_span e, wired_span want) {
  return tag == SAN_IPADDR_TAG && ip_entry_matches(e, want);
}
