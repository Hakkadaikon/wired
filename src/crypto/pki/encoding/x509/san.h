#ifndef X509_SAN_H
#define X509_SAN_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 5280 4.2.1.6 / RFC 9525 6.3, 6.4. 1 if the certificate covers hostname,
 * 0 otherwise. A DNS name matches a subjectAltName dNSName only (a
 * left-most label "*" covers exactly one label); the subject commonName
 * never identifies the service (RFC 9525 2). An IPv4 or IPv6 literal
 * (no brackets) matches iPAddress entries only. */
int x509_san_matches(wired_span tbs, wired_span hostname);

#endif
