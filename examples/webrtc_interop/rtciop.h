/* webrtc_interop: the pieces of the WebRTC echo endpoint. */
#ifndef WEBRTC_INTEROP_RTCIOP_H
#define WEBRTC_INTEROP_RTCIOP_H

#include "app/webrtc/peer/wired_rtc.h"
#include "wired.h"

/** Peers at a time. One run has one browser; the second slot is for an offer
 * that overlaps a peer the scene is about to close. */
#define RTCIOP_PEERS 2

/** What the endpoint counted, next to the wired_rtc_counts of the table. */
typedef struct {
  /** peers that opened */
  u64 up;
  /** peers that ended */
  u64 gone;
  /** voice packets received */
  u64 rtp;
  /** video frames received */
  u64 frames;
  /** key frames among them */
  u64 keys;
  /** data channel messages received */
  u64 msgs;
  /** key frame requests received */
  u64 keyreqs;
  /** echoes the peer layer refused */
  u64 unsent;
  /** UDP datagrams received, all protocols */
  u64 dg_in;
  /** UDP datagrams sent, all protocols */
  u64 dg_out;
} rtciop_counts;

/** The peer table. */
extern wired_rtc rtciop_rtc;
/** The counters of this run. */
extern rtciop_counts rtciop_n;

/** rtciop_echo.c: every callback of the table. */
wired_rtc_cb rtciop_echo(void);

/** rtciop_post.c: POST /rtc, wired_post_fn-shaped. */
u16 rtciop_post(
    void* ctx, const wired_post_req* rq, wired_obuf* out, const char** ctype);

#endif
