#ifndef WEBRTC_DCEP_RTCDC_IMPL_H
#define WEBRTC_DCEP_RTCDC_IMPL_H

/* Internal to rtcdc: rtcdc.c (API), rtcdc_chan.c (the table), rtcdc_ev.c
 * (what the association reports), rtcdc_part.c (messages that come in
 * pieces) and rtcdc_dcep.c (the DCEP messages). */

#include "app/webrtc/dcep/rtcdc.h"

enum { RTCDC_FREE, RTCDC_OPENING, RTCDC_OPEN, RTCDC_CLOSING };

/* RFC 8831 8. */
#define RTCDC_PPID_DCEP 50
#define RTCDC_PPID_TEXT 51
#define RTCDC_PPID_BIN 53
#define RTCDC_PPID_TEXT_EMPTY 56
#define RTCDC_PPID_BIN_EMPTY 57

/* One API call: what the sctp callbacks get as ctx. */
typedef struct {
  rtcdc*          d;
  const rtcdc_io* io;
  u64             now;
  sctp_io         sio;
} rtcdc_call;

rtcdc_chan* rtcdc_find(rtcdc* d, u16 sid);
/* A free entry, set up; 0 = all taken. */
rtcdc_chan* rtcdc_new(rtcdc* d, u16 sid, int st, const rtcdc_opt* opt);
/* The channel is gone: tell the application. */
void rtcdc_free(rtcdc_call* c, rtcdc_chan* ch);
/* After each call: channels closed on both sides, ACKs still owed. */
void rtcdc_sweep(rtcdc_call* c);
/* rtcdc_ev.c: set up c with the sctp callbacks. */
void rtcdc_begin(rtcdc_call* c, rtcdc* d, u64 now_ms, const rtcdc_io* io);
/* One whole message, as sctp_io.on_msg gives it. */
void rtcdc_take(rtcdc_call* c, u16 sid, u32 ppid, wired_span msg);
/* sctp_io.on_part. */
void rtcdc_sctp_part(
    void* ctx, u16 sid, u32 ppid, u32 off, wired_span piece, int state);
void rtcdc_part_reset(rtcdc* d);
/* Reset our side of sid, whether it is a channel or not. */
void rtcdc_shut(rtcdc_call* c, u16 sid);

/* One DCEP message, ordered and reliable (RFC 8832 6). */
int rtcdc_send_dcep(rtcdc_call* c, u16 sid, u16 weight, wired_span msg);
int rtcdc_send_open(
    rtcdc_call*      c,
    u16              sid,
    const rtcdc_opt* opt,
    wired_span       label,
    wired_span       protocol);
void rtcdc_send_ack(rtcdc_call* c, rtcdc_chan* ch);
void rtcdc_on_dcep(rtcdc_call* c, u16 sid, wired_span msg);
/* The first message of a channel we opened makes it open. */
void rtcdc_heard(rtcdc_call* c, rtcdc_chan* ch);

#endif
