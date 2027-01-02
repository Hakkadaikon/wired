#ifndef WEBRTC_PEER_RTCPEER_CC_H
#define WEBRTC_PEER_RTCPEER_CC_H

#include "app/webrtc/cc/rcbreak.h"
#include "app/webrtc/cc/rcrate.h"
#include "app/webrtc/cc/rcsent.h"
#include "app/webrtc/rtp/rtcp_ccfb.h"
#include "app/webrtc/rtp/rtcp_tcc.h"
#include "app/webrtc/sdp/rtcsdp.h"

/**
 * @file
 * How much one peer is sent: the rate of its path, the packets that wait
 * for it, and what the browser is told about its own.
 */

/** Streams a browser sends at most: RTCPEER_IN. */
#define RTCPEER_CC_RX 4

/** Packets remembered by their transport-wide number: this many times
 * RCSENT_LOG, half a second of RCRATE_MAX. */
#define RTCPEER_CC_TCC_LOGS 4

/** What is being counted, by class. */
enum {
  RTCPEER_CC_AUDIO, /**< goes at once, before any video */
  RTCPEER_CC_VIDEO, /**< waits for its turn, or is left out */
  RTCPEER_CC_KINDS, /**< number of classes */
};

/** What went wrong with the media of one peer and was asked for, in packets.
 * In and out are seen from here. */
typedef struct {
  u32 nack_in;  /**< the browser asked for again */
  u32 nack_out; /**< it was asked for again */
  u32 pli_in;   /**< its requests for a key frame, FIR included */
  u32 pli_out;  /**< requests it was sent */
  u32 resent;   /**< sent again */
  u32 lost;     /**< it did not get at first, by its receiver reports */
} wired_rtc_tally;

/** The counters of the last peer of a slot. */
typedef struct {
  u8              any;                     /**< there was one */
  usz             id;                      /**< its handle */
  wired_rtc_tally tally[RTCPEER_CC_KINDS]; /**< by class */
} rtcpeer_cc_last;

/** Packets of one class since the last closed interval. */
typedef struct {
  u32 packets;  /**< sent, resends among them */
  u32 octets;   /**< of them */
  u32 expected; /**< the browser should have got, by its reports */
  u32 lost;     /**< of them, before any resend */
} rtcpeer_cc_sum;

/** Feedback is read up to a number of packets it names per this time. */
#define RTCPEER_CC_READ_MS 100

/** What was read since from. */
typedef struct {
  u64 from; /**< start of the present RTCPEER_CC_READ_MS */
  u32 n;    /**< packets named so far */
} rtcpeer_cc_read;

/** A limit of the offer, as a bucket of a second. */
typedef struct {
  u64 rate; /**< 1/1000 bit per ms, or what is counted; 0 = no limit */
  i64 left; /**< 1/1000 bit */
  u64 ms;   /**< when left was brought up to date */
} rtcpeer_cc_cap;

/** One m= section that is sent. */
typedef struct {
  u32 ssrc;  /**< the stream all of this is about */
  u16 next;  /**< first number that waits */
  u16 q_n;   /**< packets that wait */
  u32 q_oct; /**< octets of them */
  u32 q_pay; /**< and of their payload */

  u8  cut;     /**< nothing until the next key frame */
  u64 cut_ms;  /**< when that began */
  u64 back_ms; /**< when it went on after the last cut */
  u32 rest_ms; /**< how long no key frame is taken either */

  rtcpeer_cc_cap cap;    /**< b= and maxaveragebitrate */
  rtcpeer_cc_cap frames; /**< max-fr */

  u8          reported; /**< max_seq and lost are set */
  u32         max_seq;  /**< of the last report block */
  i64         lost;     /**< losses counted so far */
  u32         sent;     /**< packets since that block */
  u32         resent;   /**< packets sent again, ever */
  u32         skipped;  /**< numbers left out, ever */
  rcbreak_seq media;    /**< media timeout */
  u64         rb_ms;    /**< last report block */
  u64         stop_ms;  /**< it tripped: nothing until then */
  rcsent      log;      /**< for congestion control feedback */
} rtcpeer_cc_tx;

/** One peer. */
typedef struct {
  rcrate         rate;                  /**< of the path */
  rcbreak        brk[RTCPEER_CC_KINDS]; /**< circuit breakers */
  i64            tokens;                /**< 1/1000 bit to send now */
  u64            tok_ms;                /**< when tokens was last filled */
  u64            tick_ms;               /**< last tick */
  u32            gran_ms; /**< time between ticks, longest of late */
  u8             turn;    /**< section that sends next */
  u64            due_ms;  /**< what waits was to be gone by then */
  u64            iv_ms;   /**< start of the interval */
  rtcpeer_cc_sum sum[RTCPEER_CC_KINDS]; /**< in it */
  u8             tight;                 /**< a frame was left out in it */
  u32            arrived_bps;           /**< got there in the last one */
  rtcpeer_cc_tx  tx[RTCSDP_MEDIA_MAX];  /**< by section */

  rtcpeer_cc_read fb_read;   /**< of reports on arrivals */
  rtcpeer_cc_read nack_read; /**< of NACKs */

  u8  rts_known; /**< rts is set */
  u32 rts;       /**< time of the last feedback, 1/65536 s */
  u64 rts_ext;   /**< the same without wrapping */
  u64 sweep_ms;  /**< missing packets were last looked through */

  u16    tcc_seq;                  /**< next transport-wide number */
  rcsent tcc[RTCPEER_CC_TCC_LOGS]; /**< packets by it */

  rtcp_cc_log rx[RTCPEER_CC_RX]; /**< arrivals, by stream */
  rtcp_cc_log rx_all;            /**< by transport-wide number */
  u32         rx_ssrc;           /**< a stream in it */
  u8          rx_count;          /**< reports made from it */
  u8          rx_at;             /**< next stream of the report being sent */
  u64         rx_ms;             /**< when it was begun */

  u32 limit_kbps[RTCSDP_MEDIA_MAX]; /**< wired_rtc_limit, 0 = none */
  u8  remb_end;                     /**< times the end of all limits was said */
  u64 remb_ms;                      /**< tell it again then, 0 = no need */
} rtcpeer_cc;

#endif
