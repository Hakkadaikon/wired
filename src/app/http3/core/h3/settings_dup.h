#ifndef H3_SETTINGS_DUP_H
#define H3_SETTINGS_DUP_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 9114 7.2.4. The same SETTINGS identifier MUST NOT occur more than once
 * in a SETTINGS frame; a repeated identifier is treated as H3_SETTINGS_ERROR.
 */

#define H3_SETTINGS_SEEN_MAX 16

/** RFC 9114 7.2.4: the set of SETTINGS identifiers already seen on this
 * frame, for duplicate detection. */
typedef struct {
  usz n;
  u64 ids[H3_SETTINGS_SEEN_MAX];
} h3_settings_seen;

/* Reset the set of seen identifiers to empty. */
void h3_settings_seen_init(h3_settings_seen* s);

/* Record identifier id. Returns 0 if id was already seen (duplicate ->
 * H3_SETTINGS_ERROR), 1 if it is newly recorded or the set is full (an id
 * past H3_SETTINGS_SEEN_MAX is accepted unchecked). */
int h3_settings_mark(h3_settings_seen* s, u64 id);

/* A received SETTINGS payload as a whole: H3_SETTINGS_ERROR at the first
 * bad pair -- an HTTP/2 identifier (RFC 9114 7.2.4.1), a repeated one
 * (7.2.4) or a SETTINGS_H3_DATAGRAM above 1 (RFC 9297 2.1.1) --,
 * H3_FRAME_ERROR when it ends inside a pair (RFC 9114 7.1), else 0. */
u64 h3_settings_verdict(wired_span p);

#endif
