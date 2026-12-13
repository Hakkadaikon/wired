#ifndef SPAN_H
#define SPAN_H

#include "common/platform/sys/syscall.h"

/**
 * @file
 * Value-type views that fold the SDK's recurring argument shapes into single
 * parameters, keeping every function at <=3 args without a calling cost:
 *
 *   (const u8 *p, usz n)            -> wired_span   (by value: 16 bytes, two
 *   (u8 *p, usz n)                  -> wired_mspan   registers under SysV, the
 *                                                   same as the loose pair)
 *   (u8 *out, usz cap, usz *out_len)-> wired_obuf *  (one register instead of
 *                                                   three; callee fills .len)
 *
 * These are views, not owners: a span never copies and never frees. The
 * caller's buffer must stay alive for as long as the span (or anything the
 * span was handed to) is in use. Build them with the wired_span_of /
 * wired_mspan_of / obuf_of constructors below.
 */

/**
 * Read-only view of a byte range.
 *
 * Wraps a `(const u8 *, length)` pair by value. Construct with
 * wired_span_of(); pass an empty input as `wired_span_of(0, 0)` (also written
 * `{0, 0}`). The pointed-to bytes are borrowed, never copied.
 */
typedef struct {
  const u8* p; /**< first byte of the viewed range (not owned) */
  usz       n; /**< number of readable bytes at p */
} wired_span;

/**
 * Mutable view of a byte range.
 *
 * Same shape as wired_span but writable: used for fixed-size outputs where
 * the callee fills exactly `n` bytes (e.g. a key or digest buffer).
 * Construct with wired_mspan_of().
 */
typedef struct {
  u8* p; /**< first byte of the writable range (not owned) */
  usz n; /**< number of writable bytes at p */
} wired_mspan;

/**
 * Growing output buffer view for variable-length results.
 *
 * Wraps `(u8 *out, usz cap, usz *out_len)` in one parameter: the caller
 * provides storage and capacity via obuf_of(), the callee appends and
 * advances `len`. After the call, `p[0..len)` holds the produced bytes.
 */
typedef struct {
  u8* p;   /**< caller-provided storage (not owned) */
  usz cap; /**< capacity of p in bytes */
  usz len; /**< bytes written so far; the callee advances this */
} wired_obuf;

/**
 * Marks a parameter the returned view points into (clang's lifetimebound),
 * so returning a view of a local array is rejected at compile time
 * (-Wreturn-stack-address, an error under -Werror). The pinned clang (22)
 * honors it in C; an older one ignores it with a warning, so it stays off
 * there.
 */
#if defined(__clang__) && __clang_major__ >= 22
#define WIRED_LIFETIMEBOUND __attribute__((lifetimebound))
#else
#define WIRED_LIFETIMEBOUND
#endif

/**
 * Make a read-only span over p[0..n).
 *
 * The span borrows p; the buffer must outlive every use of the returned
 * value. Example: `wired_span msg = wired_span_of(buf, buf_len);`
 *
 * @param p first byte of the range (may be 0 when n is 0)
 * @param n number of readable bytes
 * @return the view as a value type
 */
static inline wired_span wired_span_of(const u8* p WIRED_LIFETIMEBOUND, usz n) {
  wired_span s = {p, n};
  return s;
}

/**
 * Make a mutable span over p[0..n).
 *
 * The span borrows p; the buffer must outlive every use of the returned
 * value. Example: `wired_mspan out = wired_mspan_of(key, sizeof key);`
 *
 * @param p first byte of the writable range
 * @param n number of writable bytes
 * @return the view as a value type
 */
static inline wired_mspan wired_mspan_of(u8* p WIRED_LIFETIMEBOUND, usz n) {
  wired_mspan s = {p, n};
  return s;
}

/**
 * Make an output buffer over p[0..cap) with len starting at 0.
 *
 * The buffer borrows p; the storage must outlive every use of the returned
 * value. Pass its address to the producing call and read `.len` afterwards:
 * `wired_obuf ob = obuf_of(buf, sizeof buf);` ... use `ob.len`.
 *
 * @param p   caller-provided storage
 * @param cap capacity of p in bytes
 * @return the buffer view with len = 0
 */
static inline wired_obuf obuf_of(u8* p, usz cap) {
  wired_obuf b = {p, cap, 0};
  return b;
}

/**
 * Whether n more bytes fit in an output buffer.
 *
 * @param o the buffer
 * @param n bytes to append
 * @return 1 when o has at least n bytes of room left, else 0
 */
static inline int obuf_fits(const wired_obuf* o, usz n) {
  return o->cap - o->len >= n;
}

#endif
