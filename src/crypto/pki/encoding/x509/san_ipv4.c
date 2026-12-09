#include "crypto/pki/encoding/x509/san_impl.h"

static int ip_entry_matches(wired_span e, wired_span want);
static int dns_names_one(u8 tag, wired_span e, wired_span host);

/* RFC 9525 6.4: one GeneralName iPAddress entry (raw octets, 4 for IPv4,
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

/* One GeneralNames element is a dNSName entry matching host. */
static int dns_names_one(u8 tag, wired_span e, wired_span host) {
  return tag == SAN_DNSNAME_TAG && x509_entry_matches(e, host);
}

/* RFC 9525 6.3: scan the GeneralNames; 1 on a matching dNSName (DNS-ID). */
int x509_names_match(wired_span gn, wired_span host) {
  derseq     names;
  u8         tag;
  wired_span e;
  derseq_init(&names, gn);
  while (derseq_next(&names, &tag, &e)) {
    if (dns_names_one(tag, e, host)) {
      return 1;
    }
  }
  return 0;
}

/* One GeneralNames element is an iPAddress entry matching want. */
int x509_ip_names_one(u8 tag, wired_span e, wired_span want) {
  return tag == SAN_IPADDR_TAG && ip_entry_matches(e, want);
}
