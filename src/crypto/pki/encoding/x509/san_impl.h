#ifndef CRYPTO_PKI_ENCODING_X509_SAN_IMPL_H
#define CRYPTO_PKI_ENCODING_X509_SAN_IMPL_H

/* Internal to the san*.c pieces of this directory: shared types, macros
 * and the functions and tables more than one piece uses. Not public API. */

#include "common/bytes/iptext/iptext.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/pki/encoding/asn1/der.h"
#include "crypto/pki/encoding/asn1/derseq.h"
#include "crypto/pki/encoding/asn1/derval.h"
#include "crypto/pki/encoding/x509/san.h"
#include "crypto/pki/encoding/x509/x509.h"

#define SAN_DNSNAME_TAG 0x82
#define SAN_IPADDR_TAG 0x87
#define SAN_IPV4_LEN 4
#define SAN_IPV6_LEN 16

int x509_entry_matches(wired_span e, wired_span host);
int san_names(wired_span tbs, wired_span* names);
int x509_names_match(wired_span gn, wired_span host);
int x509_ip_names_one(u8 tag, wired_span e, wired_span want);

extern const u8 oid_san[3];

#endif
