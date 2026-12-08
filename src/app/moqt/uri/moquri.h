#ifndef MOQURI_H
#define MOQURI_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * moqt:// URI canonical form and its https mapping
 * (draft-jennings-moq-uri-01 4; RFC 3986 3, 6.2.2). Canonical form:
 * "moqt://" host ":" port path-abempty ["?" query]; the fragment is
 * dropped, the port is always written (443 when missing or empty), and
 * "." / ".." segments are kept. A refused URI has no canonical form. */

/** Canonical URI cap. The path a raw-QUIC client sends rides one SETUP
 * message; 1024 covers any relay URI people type, and a longer one is
 * refused, not truncated. */
#define WIRED_MOQURI_CAP 1024

/** Canonical form of a moqt:// URI.
 * @param uri the URI as typed (scheme matched case-insensitively)
 * @param out where the canonical form goes
 * @param cap bytes available at out
 * @return its length; 0 when refused or when it does not fit */
usz wired_moquri_canon(wired_span uri, u8* out, usz cap);

/** Canonical "host:port" form of a bare authority (no userinfo).
 * @param authority host [":" port]
 * @param out where the canonical form goes
 * @param cap bytes available at out
 * @return its length; 0 when refused or when it does not fit */
usz wired_moquri_authority_canon(wired_span authority, u8* out, usz cap);

/** The https URI a moqt:// URI maps to: its canonical form with the scheme
 * replaced by "https" and a ":443" port elided.
 * @param uri the URI as typed
 * @param out where the https URI goes
 * @param cap bytes available at out
 * @return its length; 0 when refused or when it does not fit */
usz wired_moquri_to_https(wired_span uri, u8* out, usz cap);

#endif
