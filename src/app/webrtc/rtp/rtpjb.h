#ifndef APP_WEBRTC_RTP_RTPJB_H
#define APP_WEBRTC_RTP_RTPJB_H

#include "app/webrtc/rtp/rtp.h"
#include "common/platform/sys/syscall.h"

/** @file
 * Reorder buffer of one received RTP stream: packets go on in sequence
 * order, each once, and a missing one is waited for only so long. */

/** One waiting packet. */
typedef struct {
  u64 ms;                /**< when it arrived */
  u16 seq;               /**< its sequence number */
  u16 len;               /**< octets in data, 0 = empty */
  u8  data[RTP_PKT_MAX]; /**< the RTP packet */
} rtpjb_slot;

/** Receives one packet.
 * @param gap 1 when at least one packet before this one was given up */
typedef void (*rtpjb_out)(void* ctx, const rtp_hdr* h, int gap);

/** Where packets go.
 * views: ctx=caller */
typedef struct {
  void*     ctx; /**< passed to out */
  rtpjb_out out; /**< called once per packet, in order */
} rtpjb_sink;

/** The buffer. Its slots are the caller's and must outlive it. */
typedef struct {
  rtpjb_slot* slots;   /**< n slots, packet seq in slot seq % n */
  usz         n;       /**< a power of two, at most 16384 */
  u32         hold_ms; /**< longest wait for a missing packet */
  usz         held;    /**< packets waiting */
  u16         next;    /**< next sequence number to hand on */
  u8          live;    /**< 0 until the first packet */
  u8          gap;     /**< a packet was given up since the last one out */
} rtpjb;

/** Use n slots (a power of two), which must outlive jb.
 *
 * @param jb      the buffer, emptied
 * @param slots   storage for the waiting packets
 * @param n       slots, at most 16384
 * @param hold_ms longest wait for a missing packet; a few round trips when
 *                it is asked for with NACK */
void rtpjb_init(rtpjb* jb, rtpjb_slot* slots, usz n, u32 hold_ms);

/** Take a received packet and hand on what is now in order. A repeated
 * packet, one already given up and one that does not parse are dropped.
 *
 * @param jb     the buffer
 * @param now_ms clock
 * @param pkt    a decrypted RTP packet of this stream
 * @param s      receives the packets now in order */
void rtpjb_push(rtpjb* jb, u64 now_ms, wired_span pkt, const rtpjb_sink* s);

/** Give up packets waited for longer than hold_ms. */
void rtpjb_tick(rtpjb* jb, u64 now_ms, const rtpjb_sink* s);

#endif
