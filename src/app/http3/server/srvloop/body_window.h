#ifndef WIRED_SRVLOOP_BODY_WINDOW_H
#define WIRED_SRVLOOP_BODY_WINDOW_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** Byte capacity of one request stream's receive window (its slot's
 * req_buf), shared by the advertised initial request-stream credit
 * (STP_DEFAULT_STREAM_DATA_REMOTE) and the tests. Must hold the largest
 * HTTP/3 frame header, two 8-byte varints (RFC 9114 7.1), or a header at
 * the window's end could never complete. Sizing: it also holds a buffered
 * request's whole HEADERS frame, so it matches the field-section limit
 * (WIRED_H3_MAX_FIELD_SECTION) and an 8000-octet :path fits (RFC 9110
 * 4.1). Per request slot, so x WIRED_SRVLOOP_MAX_STREAMS x connections. */
#define BODYWIN_CAP 10240
_Static_assert(BODYWIN_CAP % 8 == 0, "bits_shift_down slides whole bytes");

/** wired_srvloop_stream_slot.continue_len's "100 already tried" bit. */
#define SRVLOOP_CONTINUE_TRIED 0x8000

/** Lifecycle of a streamed request body. */
enum {
  BODYWIN_OPEN = 0, /**< still receiving */
  BODYWIN_DONE,     /**< fin=1 delivered */
  BODYWIN_REJECTED, /**< the sink returned 0 */
  /** the stream ended inside a frame (RFC 9114 7.1) or a capsule (RFC 9297
   * 3.3) */
  BODYWIN_FRAME_ERROR,
  /** a frame type a request stream must not carry (RFC 9114 7.2) */
  BODYWIN_FRAME_UNEXPECTED,
  /** a WT_STREAM (0x41) frame type past the stream's first bytes; the code
   * depends on the selected draft (draft-ietf-webtrans-http3-17 4.3) */
  BODYWIN_WT_SIGNAL,
  /** ended without fin, reported through wired_srvloop_on_body_abort */
  BODYWIN_ABORTED,
};

/** Receives one body chunk; fin=1 on the last. Returns 0 to stop. */
typedef int (*bodywin_sink)(void* ctx, wired_span chunk, int fin);

/** One request stream's receive window over a caller-owned BODYWIN_CAP
 * buffer: buf[0] is stream offset base. Bytes land at their offset (RFC 9000
 * 2.2) when base <= off < base + BODYWIN_CAP; have[] marks which, so only
 * the contiguous prefix (bodywin_frontier) is ever parsed. Consumed bytes
 * slide out, moving the unconsumed tail (a partial frame header,
 * out-of-order bytes) to buf[0]. Zero-initialized = empty at offset 0. */
typedef struct {
  u64 base;    /**< stream offset of buf[0] */
  u64 left;    /**< payload bytes left in the frame being parsed */
  u64 fin_off; /**< final size, valid once fin */
  u64 granted; /**< base at the last credit raise (0: initial credit only) */
  u8  have[BODYWIN_CAP / 8]; /**< bit i: buf[i] received */
  u8  fin;                   /**< final size known */
  u8  on;                    /**< HEADERS consumed, body streaming */
  u8  is_data;               /**< the frame being parsed is DATA */
  u8  state;                 /**< BODYWIN_* */
  /** RFC 9114 4.1 / 4.4: bit t set refuses frame type t (DATA 0, HEADERS
   * 1) on top of the always-refused ones: both once a trailer section has
   * arrived, HEADERS on a CONNECT stream (BODYWIN_DENY_CONNECT). */
  u8 deny;
} bodywin;

/** bodywin.deny for a CONNECT stream: only DATA follows the request
 * (RFC 9114 4.4). */
#define BODYWIN_DENY_CONNECT 0x2

/** Store the in-window part of data (stream offset off) into buf; fin
 * records the final size off + data.n. */
void bodywin_land(bodywin* w, u8* buf, u64 off, wired_span data, int fin);

/** Contiguous received bytes from buf[0]. */
usz bodywin_frontier(const bodywin* w);

/** RFC 9000 2.2: 1 if the final size is known but a byte before it has not
 * arrived yet (the FIN-carrying frame overtook a lost one). */
int bodywin_fin_gap(const bodywin* w);

/** RFC 9000 4.5: n buffered bytes (from buf[0]) cut to the final size once
 * it is known; n itself before. */
usz bodywin_clip(const bodywin* w, usz n);

/** Slide n consumed bytes out of the window: base += n. */
void bodywin_consume(bodywin* w, u8* buf, usz n);

/** Parse frames inside the frontier, passing each DATA payload to fn in
 * chunks that never cross a frame end (other frame types are skipped), and
 * slide past everything consumed. fin=1 rides on the chunk that ends the
 * last DATA frame at the final size; when nothing is left to deliver at a
 * frame boundary at the final size, fn gets an empty chunk with fin=1. A
 * final size inside a frame is BODYWIN_FRAME_ERROR, never fin=1; a frame
 * type a request stream must not carry, or HEADERS/DATA after the trailer
 * section (RFC 9114 4.1), is BODYWIN_FRAME_UNEXPECTED; a WT_STREAM type
 * is BODYWIN_WT_SIGNAL. The window slides once per call, past everything
 * parsed.
 * @return the new state */
int bodywin_pump(bodywin* w, u8* buf, bodywin_sink fn, void* ctx);

/** Receives one whole capsule (RFC 9297 3.2). Returns 0 to stop. */
typedef int (*bodywin_capsule_fn)(void* ctx, u64 type, wired_span value);

/** Byte capacity of a capsule reassembly buffer: the largest known
 * WebTransport capsule, WT_CLOSE_SESSION (a 4-byte code plus a 1024-byte
 * message, draft-ietf-webtrans-http3-15 6), behind a worst-case 16-byte
 * Type + Length header (two 8-byte varints, RFC 9000 16). */
#define BODYWIN_CAPSULE_CAP (16 + 4 + 1024)

/** Capsule bytes carried over between DATA frames and calls: a capsule
 * may straddle any number of them. Zero-initialized = empty. */
typedef struct {
  u64 skip; /**< value bytes of an oversized capsule still to drop */
  usz n;    /**< bytes held in buf */
  u8  buf[BODYWIN_CAPSULE_CAP]; /**< the held capsule bytes */
} bodywin_capq;

/** RFC 9297 3.2: in HTTP/3 the capsule data stream is the payload of the
 * stream's DATA frames. Parse frames inside the frontier as bodywin_pump
 * does, reassemble their DATA payloads into capsules (type, length, value)
 * through q, hand each whole one to fn, and slide past everything
 * consumed. A capsule too large for q is handed over with an empty value
 * and its bytes are skipped by length (an unknown type is skipped either
 * way). fn returning 0 is BODYWIN_REJECTED; the stream ending inside a
 * capsule is BODYWIN_FRAME_ERROR (RFC 9297 3.3); a clean end is
 * BODYWIN_DONE.
 * @return the new state */
int bodywin_capsules(
    bodywin* w, u8* buf, bodywin_capq* q, bodywin_capsule_fn fn, void* ctx);

/** RFC 9000 4.1/19.10: the MAX_STREAM_DATA value to send now (base +
 * BODYWIN_CAP), or 0 when base has not moved since the last one. Each
 * nonzero result is recorded and strictly larger than the previous. */
u64 bodywin_credit_due(bodywin* w);

#endif
