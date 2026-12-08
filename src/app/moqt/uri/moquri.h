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

/** Canonical authority cap: a 255-byte host, ":" and 5 port digits. */
#define WIRED_MOQURI_AUTHORITY_CAP 261

/** The canonical "host:port" a server answers to on raw QUIC. */
typedef struct {
  /** canonical "host:port" bytes */
  u8 canon[WIRED_MOQURI_AUTHORITY_CAP];
  /** bytes used in canon */
  usz n;
} wired_moquri_authority;

/** Set a from the authority of a full moqt:// URI.
 * @param a where the canonical authority goes
 * @param uri the server's moqt:// URI as typed
 * @return 1 on success, 0 when uri does not canonicalize */
int wired_moquri_authority_set(wired_moquri_authority* a, wired_span uri);

/** moqraw_policy.accept_authority hook: 1 when the received AUTHORITY
 * canonicalizes to exactly the configured one.
 * @param ctx a const wired_moquri_authority*
 * @param authority the AUTHORITY Setup Option value
 * @return 1 accept, 0 refuse */
int wired_moquri_accept_authority(void* ctx, wired_span authority);

#endif
