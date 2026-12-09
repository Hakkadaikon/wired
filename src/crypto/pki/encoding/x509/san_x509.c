#include "crypto/pki/encoding/x509/san_impl.h"

static int ip_names_match(wired_span gn, wired_span want);
static int ip_san_matches(wired_span tbs, wired_span want);
static int ipv6_san_matches(wired_span tbs, wired_span hostname);
static int dns_san_matches(wired_span tbs, wired_span hostname);

/* RFC 5280 4.2.1.6: scan the GeneralNames for iPAddress entries only. Never
 * considers dNSName entries -- an IP-literal hostname is matched solely
 * against iPAddress SAN entries, with no fallback to a dNSName entry. */
static int ip_names_match(wired_span gn, wired_span want) {
  derseq     names;
  u8         tag;
  wired_span e;
  derseq_init(&names, gn);
  while (derseq_next(&names, &tag, &e)) {
    if (x509_ip_names_one(tag, e, want)) {
      return 1;
    }
  }
  return 0;
}

/* RFC 5280 4.2.1.6 / RFC 9525 6.2, 6.4 / RFC 9110 4.3.5: an IP-literal hostname
 * is matched against a certificate's iPAddress SAN entries only -- no
 * dNSName fallback, so a certificate without a SAN never matches. */
static int ip_san_matches(wired_span tbs, wired_span want) {
  wired_span gn;
  return san_names(tbs, &gn) && ip_names_match(gn, want);
}

/* RFC 9525 6.3: a DNS name matches dNSName SAN entries (DNS-IDs) only; the
 * subject CN RDN MUST NOT identify a service (RFC 9525 2). */
static int dns_san_matches(wired_span tbs, wired_span hostname) {
  wired_span gn;
  return san_names(tbs, &gn) && x509_names_match(gn, hostname);
}

/* RFC 9525 6.4: a reference identity holding a ':' is an IPv6 address (no
 * DNS name has one), compared with 16-octet iPAddress entries only; one
 * that does not parse (an RFC 9844 3 zone ID included) matches nothing. */
static int ipv6_san_matches(wired_span tbs, wired_span hostname) {
  u8 ip[SAN_IPV6_LEN];
  return iptext_v6_parse(hostname, ip) &&
         ip_san_matches(tbs, wired_span_of(ip, SAN_IPV6_LEN));
}

int x509_san_matches(wired_span tbs, wired_span hostname) {
  u8 ipv4[SAN_IPV4_LEN];
  if (iptext_v4_parse(hostname, ipv4)) {
    return ip_san_matches(tbs, wired_span_of(ipv4, SAN_IPV4_LEN));
  }
  if (iptext_v6_shaped(hostname)) {
    return ipv6_san_matches(tbs, hostname);
  }
  return dns_san_matches(tbs, hostname);
}
