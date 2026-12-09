#ifndef UTIL_BYTES_H
#define UTIL_BYTES_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/**
 * @file
 * Cursor byte-copy helpers shared by the frame codecs. Inline so multiple
 * codec translation units can use them without redefining a static helper.
 */

/**
 * Append src into buf at *off.
 *
 * Both buf and src are borrowed views: no ownership transfers and nothing is
 * copied into new storage, so buf and src must stay alive (and unmoved) only
 * for the duration of this call.
 *
 * @param buf destination buffer (its .n is the total capacity)
 * @param off write cursor into buf; advanced by src.n on success
 * @param src bytes to append
 * @return 1 ok, 0 if no room.
 */
static inline int bytes_put(wired_mspan buf, usz* off, wired_span src) {
  if (*off + src.n > buf.n) {
    return 0;
  }
  for (usz i = 0; i < src.n; i++) {
    buf.p[*off + i] = src.p[i];
  }
  *off += src.n;
  return 1;
}

/**
 * Copy dst.n bytes into dst from *off (buf total).
 *
 * Both buf and dst are borrowed views: no ownership transfers, and each must
 * stay alive (and unmoved) only for the duration of this call.
 *
 * @param buf source buffer to read from
 * @param off read cursor into buf; advanced by dst.n on success
 * @param dst destination; exactly dst.n bytes are copied
 * @return 1 ok, 0 if truncated.
 */
static inline int bytes_take(wired_span buf, usz* off, wired_mspan dst) {
  if (*off + dst.n > buf.n) {
    return 0;
  }
  for (usz i = 0; i < dst.n; i++) {
    dst.p[i] = buf.p[*off + i];
  }
  *off += dst.n;
  return 1;
}

/**
 * Freestanding byte copy.
 *
 * Even under -ffreestanding -fno-builtin the compiler still emits
 * `memcpy`/`memset` calls for struct and array copies/zeroing (e.g.
 * modexp.c, ed25519_sign.c, respond.c), and with -nostdlib no libc supplies
 * them. The SDK owns these primitives; each freestanding binary's mandatory
 * libc-named `memcpy`/`memset` shim (the symbol names the compiler
 * hard-codes) just forwards to these.
 *
 * @param dst destination buffer (must not overlap src)
 * @param src source buffer
 * @param n   number of bytes to copy
 * @return dst
 */
static inline void* bytes_memcpy(void* dst, const void* src, usz n) {
  u8*       d = dst;
  const u8* s = src;
  for (usz i = 0; i < n; i++) {
    d[i] = s[i];
  }
  return dst;
}

/**
 * Byte copy toward lower addresses: dst may overlap src as long as dst
 * <= src (a forward copy then never reads a byte it already overwrote),
 * e.g. sliding a buffer's tail down to its front.
 *
 * The loop is the same as bytes_memcpy's today, but only this contract
 * promises forward order: bytes_memcpy stays free to copy in any order.
 *
 * @param dst destination, at or below src
 * @param src source buffer
 * @param n   number of bytes to copy
 * @return dst
 */
static inline void* bytes_move_down(void* dst, const void* src, usz n) {
  u8*       d = dst;
  const u8* s = src;
  for (usz i = 0; i < n; i++) {
    d[i] = s[i];
  }
  return dst;
}

/**
 * Freestanding byte fill. See bytes_memcpy() for why the SDK owns this.
 *
 * @param dst buffer to fill
 * @param c   fill byte (truncated to u8)
 * @param n   number of bytes to fill
 * @return dst
 */
static inline void* bytes_memset(void* dst, int c, usz n) {
  u8* d = dst;
  for (usz i = 0; i < n; i++) {
    d[i] = (u8)c;
  }
  return dst;
}

/**
 * Zero n bytes of secret material at dst through a volatile pointer, so the
 * stores survive even when dst is never read again (a dead-store-eliminated
 * bytes_memset of a dying local would leave the key in memory).
 *
 * @param dst buffer to wipe
 * @param n   number of bytes to wipe
 */
static inline void bytes_wipe(void* dst, usz n) {
  volatile u8* d = dst;
  for (usz i = 0; i < n; i++) {
    d[i] = 0;
  }
}

/**
 * bytes_wipe for word arrays (field elements, points): one volatile 64-bit
 * store per word instead of eight byte stores, for hot per-window temporaries.
 *
 * @param dst word buffer to wipe
 * @param n   number of bytes to wipe (a multiple of 8)
 */
static inline void bytes_wipe64(u64* dst, usz n) {
  volatile u64* d = dst;
  for (usz i = 0; i < n / 8; i++) {
    d[i] = 0;
  }
}

/**
 * Freestanding NUL-terminated string length. src/ has no libc strlen.
 *
 * @param s NUL-terminated string
 * @return number of bytes before the terminating NUL
 */
static inline usz wired_cstr_len(const char* s) {
  usz n = 0;
  while (s[n]) {
    n++;
  }
  return n;
}

/**
 * Bounded NUL-terminated string length: stops at cap when no NUL comes
 * first, so a caller can tell an over-long string (result == cap).
 *
 * @param s NUL-terminated string
 * @param cap most bytes to look at
 * @return bytes before the NUL, or cap
 */
static inline usz wired_cstr_nlen(const char* s, usz cap) {
  usz n = 0;
  while (n < cap && s[n]) {
    n++;
  }
  return n;
}

/**
 * ASCII lowercase of one octet (A-Z -> a-z, everything else unchanged).
 *
 * @param c input octet
 * @return lowercased octet
 */
static inline u8 ascii_lower(u8 c) {
  return (c >= 'A' && c <= 'Z') ? (u8)(c | 0x20) : c;
}

/**
 * Value of one ASCII decimal digit.
 *
 * @param c input octet
 * @return 0-9, or -1 if c is not '0'-'9'.
 */
static inline int ascii_dec(u8 c) {
  return (c >= '0' && c <= '9') ? c - '0' : -1;
}

/**
 * Value of one ASCII hex digit, either case.
 *
 * @param c input octet
 * @return 0-15, or -1 if c is not a hex digit.
 */
static inline int ascii_hex(u8 c) {
  u8 l = ascii_lower(c);
  return (l >= 'a' && l <= 'f') ? l - 'a' + 10 : ascii_dec(c);
}

/**
 * Offset of the first c in s at or after from.
 *
 * @param s span to search
 * @param from first offset to look at
 * @param c octet to find
 * @return its offset; if absent, s.n, or from itself when from > s.n.
 */
static inline usz bytes_find(wired_span s, usz from, u8 c) {
  usz i = from;
  while (i < s.n && s.p[i] != c) {
    i++;
  }
  return i;
}

/**
 * RFC 9525 6.3: ASCII case-insensitive equality of two DNS-name-shaped byte
 * spans (host names, SNI values). Non-ASCII bytes compare bytewise (no
 * folding applied outside A-Z).
 *
 * @param a first span
 * @param b second span
 * @return 1 if equal length and equal after ASCII case-folding, 0 otherwise.
 */
static inline int ascii_dns_eq(wired_span a, wired_span b) {
  usz diff = 0;
  if (a.n != b.n) {
    return 0;
  }
  for (usz i = 0; i < a.n; i++) {
    diff |= (usz)(ascii_lower(a.p[i]) ^ ascii_lower(b.p[i]));
  }
  return diff == 0;
}

/**
 * Byte-exact span equality (public data; not constant-time in the length).
 *
 * @param a first span
 * @param b second span
 * @return 1 if a and b have the same length and octets, 0 otherwise.
 */
static inline int bytes_span_eq(wired_span a, wired_span b) {
  u8 diff = 0;
  if (a.n != b.n) {
    return 0;
  }
  for (usz i = 0; i < a.n; i++) {
    diff |= (u8)(a.p[i] ^ b.p[i]);
  }
  return diff == 0;
}

/**
 * The octets of s from offset from up to (not including) to.
 *
 * @param s span to cut (from <= to <= s.n)
 * @param from first offset kept
 * @param to first offset dropped
 * @return a view into s
 */
static inline wired_span bytes_sub(wired_span s, usz from, usz to) {
  return wired_span_of(s.p + from, to - from);
}

#endif
