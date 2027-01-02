#include "app/webrtc/rtp/opuspl.h"

/* RFC 6716 3.1 Table 2: samples per frame, by configuration number. */
static const u16 opuspl_frame[32] = {
    480, 960, 1920, 2880, 480, 960, 1920, 2880, /* SILK NB, MB */
    480, 960, 1920, 2880, 480, 960, 480,  960,  /* SILK WB, hybrid */
    120, 240, 480,  960,  120, 240, 480,  960,  /* CELT NB, WB */
    120, 240, 480,  960,  120, 240, 480,  960}; /* CELT SWB, FB */

/* Frames in the packet (3.2): 1, 2, 2, or the count in the second octet. */
static u32 opuspl_count(wired_span pkt) {
  static const u8 fixed[3] = {1, 2, 2};
  u8              c        = pkt.p[0] & 3;
  if (c < 3) {
    return fixed[c];
  }
  return pkt.n >= 2 ? pkt.p[1] & 0x3f : 0;
}

u32 opuspl_samples(wired_span pkt) {
  if (pkt.n == 0) {
    return 0;
  }
  u32 n = opuspl_count(pkt) * opuspl_frame[pkt.p[0] >> 3];
  return n <= OPUSPL_SAMPLES_MAX ? n : 0;
}
