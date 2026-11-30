#ifndef APP_NOSTR_NIP05_NIP05JSON_H
#define APP_NOSTR_NIP05_NIP05JSON_H

/* NIP-05: the `names` lookup in a /.well-known/nostr.json body, on the
 * nostrev JSON lexer. Any RFC 8259 value is accepted in members the lookup
 * does not need (numbers with sign, fraction and exponent included), but
 * strings must be valid UTF-8 without raw control bytes and nesting is
 * capped at NOSTREV_MAX_DEPTH (8), as in nostrev: a body breaking either
 * is malformed. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* The value of names[name] in json, an object whose "names" member (if
 * any) is an object; keys are compared after decoding. When a key repeats,
 * the last one wins (as encoding/json). Strings decode into buf[0..cap)
 * (cap >= json.n always suffices).
 * @return 1 and *value (a view into buf) when names[name] is a string;
 *   0 when json is well-formed but has no such name; -1 when json is
 *   malformed, names is not an object, names[name] is not a string, or
 *   buf is too small */
int nip05json_lookup(
    wired_span json, wired_span name, u8* buf, usz cap, wired_span* value);

#endif
