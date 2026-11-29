#ifndef LEGACY_FIELDS_H
#define LEGACY_FIELDS_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 8446 4.1.2: 1 if the ClientHello ch_msg (len bytes) carries exactly
 * the single null compression method (0x01 0x00), 0 otherwise (legacy_version
 * is ignored by a TLS 1.3 server, 4.2.1). */
int legacy_compression_ok(const u8* ch_msg, usz len);

#endif
