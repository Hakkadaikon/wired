#ifndef APP_WEBRTC_CC_RCRATE_H
#define APP_WEBRTC_CC_RCRATE_H

#include "app/webrtc/cc/rcnada.h"
#include "app/webrtc/cc/rctfrc.h"

/** @file
 * How fast one transport may send RTP: NADA once the browser sends
 * congestion control feedback, what its receiver reports allow until then. */

/** Rate kept whatever is reported: RMIN of RFC 8698. Less carries no video,
 * and the circuit breaker watches over the rest. */
#define RCRATE_MIN 150000
/** Most anyone is sent. */
#define RCRATE_MAX 20000000
/** Round trip assumed until one is known. */
#define RCRATE_RTT_MS 100
/** Octets the first round trip may hold (RFC 6928 2: ten segments), up to one
 * of RCRATE_RTT_MS. Over a longer one it starts at the same rate. */
#define RCRATE_FIRST 14600

/** The controllers of one transport. */
typedef struct {
  rctfrc tfrc;      /**< works on receiver reports */
  rcnada nada;      /**< works on feedback */
  u8     fed;       /**< feedback comes: nada counts */
  u8     fb_n;      /**< feedback packets so far, 8 at most */
  u8     heard;     /**< a receiver report came since wait_ms */
  u8     rtt_known; /**< rtt_ms is measured */
  u32    rtt_ms;    /**< smoothed round trip */
  u32    fb_gap_ms; /**< smoothed time between two feedback packets */
  u64    fb_ms;     /**< last feedback */
  u64    wait_ms;   /**< first video packet since then, 0 = none */
  u32    remb_bps;  /**< last estimate of the browser, 0 = none */
} rcrate;

/** Start over, as on a path nothing is known of. */
void rcrate_init(rcrate* c);

/** The rate allowed now, bit/s. */
u32 rcrate_bps(const rcrate* c);

/** Not above this from now on, as the circuit breaker would trip at twice
 * that (RFC 8083 4.3). RCRATE_MIN is always left.
 * @param c the controllers
 * @param bps rcbreak.most_bps, 0 = no limit */
void rcrate_most(rcrate* c, u32 bps);

/** A round trip was measured. */
void rcrate_rtt(rcrate* c, u32 ms);

/** An interval of receiver reports ends. in->rtt_ms is filled in. */
void rcrate_interval(rcrate* c, rctfrc_in* in);

/** A feedback packet was passed to c->nada packet by packet. */
void rcrate_feedback(rcrate* c, u64 now_ms, int limited);

/** 1 = the path had a queue or loss after this time; without feedback nobody
 * knows, and it counts as if. */
int rcrate_busy_since(const rcrate* c, u64 ms);

/** A video packet leaves: feedback is to be expected. For voice alone
 * browsers send none (measured with Chrome 159). */
void rcrate_sent(rcrate* c, u64 now_ms);

/** Call often. One feedback packet that is missing says nothing. When several
 * are although packets leave, the rate is halved, as the path may have failed
 * (RFC 8888 5). When receiver reports still come, or the feedback was never
 * regular (Firefox 152 pauses it for seconds), the path works and only the
 * feedback is missing: what the reports say is used until it is back. */
void rcrate_tick(rcrate* c, u64 now_ms);

/** The browser's own estimate (goog-remb) came. libwebrtc computes it from
 * the delay and lets it grow to 1.5 times what it receives: for a stream
 * that is not always as large as it could be it says little. A fall below
 * what arrives is the one sure sign, of a queue that grows.
 * @param c the controllers
 * @param remb_bps the estimate
 * @param arrived_bps what the browser receives now */
void rcrate_remb(rcrate* c, u32 remb_bps, u32 arrived_bps);

#endif
