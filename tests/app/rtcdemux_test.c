#include "app/webrtc/demux/rtcdemux.h"

#include "test.h"

/* The first-byte ranges of RFC 9443 3 (Figure 3), which updates RFC 7983 7.
 * ZRTP (16-19) is not served, so it counts as no match. */

static int rtcdmxt_expect(int b) {
  static const struct {
    int lo, hi, want;
  } r[] = {
      {0, 3, RTCDEMUX_STUN},    {4, 19, RTCDEMUX_DROP},
      {20, 63, RTCDEMUX_DTLS},  {64, 127, RTCDEMUX_QUIC},
      {128, 191, RTCDEMUX_RTP}, {192, 255, RTCDEMUX_QUIC},
  };
  for (usz i = 0; i < 6; i++) {
    if (b >= r[i].lo && b <= r[i].hi) {
      return r[i].want;
    }
  }
  return -1;
}

static void test_rtcdemux_every_first_byte(void) {
  u8 dg[20] = {0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42};
  for (int b = 0; b < 256; b++) {
    dg[0] = (u8)b;
    CHECK(rtcdemux_class(wired_span_of(dg, sizeof dg)) == rtcdmxt_expect(b));
  }
}

/* RFC 8489 5: 20 header bytes and the magic cookie, or it is no STUN. */
static void test_rtcdemux_stun_needs_header_and_cookie(void) {
  u8 dg[20] = {0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42};
  CHECK(rtcdemux_class(wired_span_of(dg, 19)) == RTCDEMUX_DROP);
  CHECK(rtcdemux_class(wired_span_of(dg, 1)) == RTCDEMUX_DROP);
  dg[7] ^= 1;
  CHECK(rtcdemux_class(wired_span_of(dg, 20)) == RTCDEMUX_DROP);
  CHECK(rtcdemux_class(wired_span_of(0, 0)) == RTCDEMUX_DROP);
}

/* RFC 5761 4: RTCP's packet types 192-223 against RTP's marker and payload
 * type. */
static void test_rtcdemux_rtcp_or_rtp(void) {
  u8 dg[2] = {0x80, 200};
  CHECK(rtcdemux_is_rtcp(wired_span_of(dg, 2)) == 1);
  CHECK(rtcdemux_is_rtcp(wired_span_of(dg, 1)) == 0);
  dg[1] = 192;
  CHECK(rtcdemux_is_rtcp(wired_span_of(dg, 2)) == 1);
  dg[1] = 223;
  CHECK(rtcdemux_is_rtcp(wired_span_of(dg, 2)) == 1);
  dg[1] = 191; /* marker, payload type 63 */
  CHECK(rtcdemux_is_rtcp(wired_span_of(dg, 2)) == 0);
  dg[1] = 224; /* marker, payload type 96 */
  CHECK(rtcdemux_is_rtcp(wired_span_of(dg, 2)) == 0);
  dg[1] = 111;
  CHECK(rtcdemux_is_rtcp(wired_span_of(dg, 2)) == 0);
}

void test_rtcdemux(void) {
  test_rtcdemux_every_first_byte();
  test_rtcdemux_stun_needs_header_and_cookie();
  test_rtcdemux_rtcp_or_rtp();
}
