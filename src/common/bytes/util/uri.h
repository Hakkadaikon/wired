#ifndef UTIL_URI_H
#define UTIL_URI_H

#include "common/bytes/util/bytes.h"

/**
 * @file
 * RFC 3986 octet classes shared by the URI checkers and canonicalizers.
 */

/**
 * Whether c is one of the octets of a NUL-terminated set.
 *
 * @param set the octets to look for
 * @param c input octet
 * @return 1 if c is in set, 0 otherwise.
 */
static inline int bytes_in(const char* set, u8 c) {
  wired_span s = wired_span_of((const u8*)set, wired_cstr_len(set));
  return bytes_find(s, 0, c) < s.n;
}

/**
 * RFC 3986 2.3 unreserved: ALPHA / DIGIT / "-" / "." / "_" / "~".
 *
 * @param c input octet
 * @return 1 if unreserved, 0 otherwise.
 */
static inline int ascii_unreserved(u8 c) {
  return (u8)(ascii_lower(c) - 'a') < 26u || bytes_in("0123456789-._~", c);
}

/**
 * RFC 3986 2.1 pct-encoded ("%" HEXDIG HEXDIG) at s.p[i], all of it in s.
 *
 * @param s input span
 * @param i offset of the "%"
 * @return 1 if well-formed, 0 otherwise.
 */
static inline int ascii_pct_ok(wired_span s, usz i) {
  return i + 2 < s.n && ascii_hex(s.p[i + 1]) >= 0 &&
         ascii_hex(s.p[i + 2]) >= 0;
}

/**
 * Walk s one token at a time: tok returns the octets the token at s.p[i]
 * spans, 0 to stop on a malformed one.
 *
 * @param s input span
 * @param tok token reader, given ctx, s and the offset
 * @param ctx passed through to tok
 * @return 1 if every octet was consumed, 0 if tok stopped early.
 */
static inline int bytes_each(
    wired_span s, usz (*tok)(void* ctx, wired_span s, usz i), void* ctx) {
  usz i = 0;
  usz k = 1;
  while (i < s.n && k) {
    k = tok(ctx, s, i);
    i += k;
  }
  return i >= s.n;
}

#endif
