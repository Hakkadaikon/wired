#ifndef SRVLOOP_STRAY_H
#define SRVLOOP_STRAY_H

#include "common/platform/sys/syscall.h"

/* The stray stash of wired_srvloop (srvloop_wt.h), split out for the
 * Halstead file cap. */

/** Entries in the stray stash (wired_srvloop.strays): what a peer sends
 * behind a lost first packet whose resend is lost as well, two round trips.
 * In slow start those are 10 + 20 packets (RFC 9002 7.2 and 7.3.1); a
 * browser with a 555 kbit/s uplink sent 13. A frame that finds every entry
 * in use is not kept and its packet is not acknowledged, so the peer sends
 * it again.
 * shortcut: a peer with more packets than this in flight can still fill the
 * stash and then waits, all its streams with it, until a probe brings the
 * missing first bytes; to lift that, keep such frames in the stream's own
 * receive window. */
#define WIRED_SRVLOOP_STRAY_MAX 32

/** Bytes one stray entry holds: one STREAM frame of a full-size packet. A
 * larger frame is refused the same way as one that finds no entry. */
#define WIRED_SRVLOOP_STRAY_CAP 1400

/** RFC 9000 2.2: one STREAM frame that arrived ahead of its stream's first
 * bytes, before the stream's kind (WebTransport or not) could be told. Its
 * packet is acknowledged, so the peer never sends it again: it is kept
 * here and lands once the leading bytes arrive (dispatch_stray.c). */
typedef struct {
  u64 stream_id;                     /**< the stream the frame is for */
  u64 offset;                        /**< its stream offset (never 0) */
  u16 len;                           /**< bytes valid in data */
  u8  fin;                           /**< the frame's FIN bit */
  u8  used;                          /**< 1 while the entry holds a frame */
  u8  data[WIRED_SRVLOOP_STRAY_CAP]; /**< the frame's bytes */
} wired_srvloop_stray;

/** The stash: stray frames, each kept until its stream's leading bytes
 * arrive. No entry in use is ever overwritten. */
typedef struct {
  wired_srvloop_stray e[WIRED_SRVLOOP_STRAY_MAX]; /**< the entries */
  u8 n; /**< entries in use: 0 lets every landing skip the stash */
  /** 1 when a frame of the packet being dispatched found no room: that
   * packet is then not acknowledged (srvloop_stray_ackable). */
  u8 refused;
} wired_srvloop_strays;

#endif
