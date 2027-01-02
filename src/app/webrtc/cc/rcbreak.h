#ifndef APP_WEBRTC_CC_RCBREAK_H
#define APP_WEBRTC_CC_RCBREAK_H

#include "app/webrtc/cc/rcmath.h"

/** @file
 * The circuit breakers of RFC 8083: they stop a class of RTP streams that
 * does far more harm than a rate control lets it do, because the control, or
 * the feedback it works on, fails. One rcbreak covers the streams of one
 * class (audio, or video) on one transport, as section 8 of the RFC allows
 * for streams with the same DSCP value. */

/** Reports the loss is averaged over at most: 15 s of two per second. */
#define RCBREAK_REPORTS 30
/** Silence after which the RTCP timeout trips: three intervals Td of the
 * fixed 5 s (4.1). */
#define RCBREAK_RTCP_MS 15000
/** A stop lasts at least as long as what led to it, at least this long, */
#define RCBREAK_STOP_MIN_MS 5000
/** and twice as long each time, up to this. */
#define RCBREAK_STOP_MAX_MS 60000

/** One reporting interval. */
typedef struct {
  u32 ms;       /**< its length */
  u32 packets;  /**< sent in it */
  u32 octets;   /**< of them */
  u32 fraction; /**< lost, Q16 */
  u32 rtt_ms;   /**< round trip at its end */
} rcbreak_iv;

/** State of one class. */
typedef struct {
  rcbreak_iv iv[RCBREAK_REPORTS]; /**< the last intervals */
  u8         at;                  /**< next entry */
  u8         n;                   /**< entries used */
  u64        quiet_ms;            /**< stopped until then, 0 = running */
  u32        stop_ms;             /**< length of the last stop, 0 = none yet */
  u32        most_bps;  /**< half of the rate that trips, 0 = no loss known */
  u64        silent_ms; /**< sending without a report since, 0 = not */
} rcbreak;

/** One m= section for the media timeout (4.2). */
typedef struct {
  u32 max_seq; /**< extended highest number reported */
  u8  known;   /**< max_seq is set */
  u8  stale;   /**< reports in a row without a new number */
  u32 limit;   /**< MEDIA_TIMEOUT, in reports */
  u32 span_ms; /**< time the stale ones took */
} rcbreak_seq;

/** 1 = nothing of this class may be sent now. */
int rcbreak_open(const rcbreak* b, u64 now_ms);

/** Something of this class is sent now. */
void rcbreak_sent(rcbreak* b, u64 now_ms);

/** RTCP came: a report whatever it is about (4.1), or reduced-size feedback
 * without one (5). */
void rcbreak_heard(rcbreak* b);

/** Close a reporting interval and look at the congestion breaker (4.3).
 * @param b the class
 * @param now_ms time
 * @param iv the interval
 * @param gop_ms length of a group of frames (G * Tf)
 * @return 1 when it tripped now */
int rcbreak_report(rcbreak* b, u64 now_ms, const rcbreak_iv* iv, u32 gop_ms);

/** Call often. @return 1 when the RTCP timeout tripped now (4.1) */
int rcbreak_tick(rcbreak* b, u64 now_ms);

/** A report block about a section that sent since the last one.
 * @param s       the section
 * @param max_seq extended highest number in the block
 * @param tdr_ms time between reports
 * @param rtt_ms round trip
 * @return 0, or the time it took when the media timeout is reached: the
 * section stops for at least as long (4.5) */
u32 rcbreak_block(rcbreak_seq* s, u32 max_seq, u32 tdr_ms, u32 rtt_ms);

/** The section does not send: its media timeout is cancelled (4.2). */
void rcbreak_cancel(rcbreak_seq* s);

/** Stop the class for at least span_ms. */
void rcbreak_trip(rcbreak* b, u64 now_ms, u32 span_ms);

#endif
