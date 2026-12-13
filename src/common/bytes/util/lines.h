#ifndef WIRED_UTIL_LINES_H
#define WIRED_UTIL_LINES_H

#include "common/bytes/util/bytes.h"

/**
 * @file
 * Line and blank-separated token scanning for line-oriented config text
 * (resolv.conf(5), hosts(5)).
 */

/**
 * Space or tab: the field separator of line-oriented config files
 * (resolv.conf(5), hosts(5)).
 *
 * @param c octet
 * @return 1 for a space or a tab, 0 otherwise
 */
static inline int ascii_blank(u8 c) { return c == ' ' || c == '\t'; }

/**
 * Offset of the first non-blank (ascii_blank) octet of s at or after i.
 *
 * @param s span to scan
 * @param i first offset to look at
 * @return that offset, or s.n (i itself when i > s.n)
 */
static inline usz bytes_skip_blank(wired_span s, usz i) {
  while (i < s.n && ascii_blank(s.p[i])) {
    i++;
  }
  return i;
}

/**
 * End of the token starting at i: the first blank octet at or after i.
 *
 * @param s span to scan
 * @param i token start
 * @return offset of the first blank, or s.n (i itself when i > s.n)
 */
static inline usz bytes_token_end(wired_span s, usz i) {
  while (i < s.n && !ascii_blank(s.p[i])) {
    i++;
  }
  return i;
}

/**
 * The line of s starting at *off, without its newline; *off moves past
 * the newline. Loop while *off < s.n.
 *
 * @param s   text
 * @param off line start; advanced to the next line's start
 * @return the line
 */
static inline wired_span bytes_next_line(wired_span s, usz* off) {
  usz e = bytes_find(s, *off, '\n');
  usz b = *off;
  *off  = e + 1;
  return wired_span_of(s.p + b, e - b);
}

/**
 * Bytes of the space-delimited token at the start of a NUL-terminated
 * list such as "moqt-22qx moqt-19qx" (the ALPN lists of the run's
 * configuration).
 *
 * @param p the token start, inside a NUL-terminated string
 * @return bytes before the next space or the terminator
 */
static inline usz cstr_tok_len(const char* p) {
  usz n = 0;
  while (p[n] != ' ' && p[n] != 0) {
    n++;
  }
  return n;
}

#endif
