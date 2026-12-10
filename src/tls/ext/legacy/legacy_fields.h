#ifndef LEGACY_FIELDS_H
#define LEGACY_FIELDS_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 9846 4.2.2: 1 if the ClientHello ch_msg (len bytes) carries exactly
 * the single null compression method (0x01 0x00), 0 otherwise. */
int legacy_compression_ok(const u8* ch_msg, usz len);

/* RFC 9846 4.2.2, Appendix E.5: 1 if the ClientHello ch_msg (len bytes)
 * carries legacy_version 0x0303, 0 otherwise or when it is malformed. */
int legacy_ch_version_ok(const u8* ch_msg, usz len);

#endif
