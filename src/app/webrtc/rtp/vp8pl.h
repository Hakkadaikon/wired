#ifndef APP_WEBRTC_RTP_VP8PL_H
#define APP_WEBRTC_RTP_VP8PL_H

#include "app/webrtc/rtp/rtp.h"
#include "common/bytes/span/span.h"

/** @file
 * The RTP payload format for VP8 (RFC 7741): packets to whole frames and
 * frames to packets. Only complete frames leave the receiver (4.5.1), and
 * after a loss none until the next key frame. */

/** Payload descriptor octets vp8pl_split writes: the first octet, the
 * extension octet and a 15-bit PictureID (RFC 7741 4.2). */
#define VP8PL_DESC_LEN 4

/** A payload descriptor, as far as it matters here. */
typedef struct {
  u8  start; /**< S = 1 and PID = 0: the frame's first packet */
  usz len;   /**< octets of the descriptor */
} vp8pl_desc;

/** Read the descriptor at the start of a payload (RFC 7741 4.2).
 * @return 1, or 0 when it is cut off or nothing follows it */
int vp8pl_desc_read(wired_span payload, vp8pl_desc* d);

/** 1 when frame is a VP8 key frame: P = 0 (RFC 7741 4.3) and the start code
 * of RFC 6386 9.1. */
int vp8pl_is_key(wired_span frame);

/** What the first packet of a frame tells. */
typedef struct {
  u8  key;    /**< a key frame; the rest is 0 otherwise */
  u16 width;  /**< in pixels */
  u16 height; /**< in pixels */
} vp8pl_info;

/** Look at the start of a frame.
 * @return 1, or 0 when payload does not hold one */
int vp8pl_look(wired_span payload, vp8pl_info* f);

/** Where frames go.
 * views: ctx=caller */
typedef struct {
  void* ctx; /**< passed to on_frame */
  /** One whole frame; the view ends with the call. */
  void (*on_frame)(void* ctx, wired_span frame, u32 ts, int key);
} vp8pl_sink;

/** Frame assembly.
 * views: buf=caller */
typedef struct {
  wired_mspan buf;      /**< holds the frame being put together */
  usz         n;        /**< octets in it */
  u32         ts;       /**< its RTP timestamp */
  u8          open;     /**< a frame is being put together */
  u8          need_key; /**< waiting for a key frame: ask for one (PLI) */
} vp8pl_rx;

/** Start with a buffer for the largest frame accepted; it must outlive
 * rx. */
void vp8pl_rx_init(vp8pl_rx* rx, wired_mspan buf);

/** Add the stream's next packet, in sequence order.
 *
 * @param rx  frame assembly
 * @param h   the parsed packet
 * @param gap 1 when a packet before this one is lost (rtpjb_out)
 * @param s   receives the frame when this packet completes one */
void vp8pl_rx_push(
    vp8pl_rx* rx, const rtp_hdr* h, int gap, const vp8pl_sink* s);

/** Write the next payload of a frame: descriptor and frame octets. The
 * packet that carries the last one (*off == frame.n) needs the marker bit.
 *
 * @param frame the encoded frame
 * @param off   start with 0
 * @param max   most payload octets, above VP8PL_DESC_LEN
 * @param pid   PictureID, one more for each frame (15 bits are used)
 * @param out   where the payload is appended
 * @return octets appended to out, or 0 at the end or without room */
usz vp8pl_split(wired_span frame, usz* off, usz max, u16 pid, wired_obuf* out);

#endif
