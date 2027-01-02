#include "rtcsdp_fixture.h"

/* What an offer says about amounts, and the rest of it that the answer has
 * to follow: b=, the codec parameters, a=ptime, trr-int, lip sync groups and
 * extension IDs of the extended range.
 *
 * Test list: each b= type at each level, the boundary of the AS rule, values
 * past 32 bits; our own b=; the parameters, in odd spellings; feedback kinds;
 * LS groups with one, two and no stream; IDs 4095 to 4352, and with no ID
 * left. */

static const rtcsdp_media* rtcsdpt_m(usz i) { return &rtcsdpt_o.m[i]; }

/* The base offer with lines added to the video section's b= place. */
static int rtcsdpt_video_b(const char* lines) {
  static char to[400];
  snprintf(to, sizeof to, "96 97\r\nc=IN IP4 0.0.0.0\r\n%sa=mid:v", lines);
  return rtcsdpt_with("96 97\r\nc=IN IP4 0.0.0.0\r\na=mid:v", to);
}

static int rtcsdpt_session_b(const char* lines) {
  static char to[400];
  snprintf(to, sizeof to, "s=-\r\n%st=0 0", lines);
  return rtcsdpt_with("s=-\r\nt=0 0", to);
}

/* RFC 9429 5.10 */
static void test_rtcsdp_send_limit(void) {
  static const struct {
    const char* b;
    u32         bps;
  } t[] = {
      {"", RTCSDP_BW_NONE},
      {"b=TIAS:500000\r\n", 500000},
      {"b=TIAS:0\r\n", 0},
      {"b=AS:500\r\n", 459000},
      {"b=AS:17\r\n", 150},
      {"b=AS:16\r\n", 0},
      {"b=AS:0\r\n", 0},
      {"b=TIAS:64000\r\nb=AS:10\r\n", 64000},
      {"b=AS:10\r\nb=TIAS:64000\r\n", 64000},
      {"b=CT:100\r\n", RTCSDP_BW_NONE},
      {"b=X-YZ:128\r\n", RTCSDP_BW_NONE},
      {"b=TIAS:4294967295\r\n", 4294967294u},
      {"b=TIAS:18446744073709551615\r\n", 4294967294u},
      {"b=AS:4294967295\r\n", 4294967294u}};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    CHECK(rtcsdpt_video_b(t[i].b));
    CHECK(rtcsdpt_m(1)->max_bps == t[i].bps);
    CHECK(rtcsdpt_m(0)->max_bps == RTCSDP_BW_NONE);
    CHECK(rtcsdpt_o.ct_bps == RTCSDP_BW_NONE);
  }
}

/* RFC 9429 5.10: of the session, CT counts and AS does not. */
static void test_rtcsdp_session_limit(void) {
  CHECK(rtcsdpt_session_b("b=CT:300\r\nb=AS:200\r\nb=TIAS:100\r\n"));
  CHECK(rtcsdpt_o.ct_bps == 300000);
  CHECK(rtcsdpt_m(0)->max_bps == RTCSDP_BW_NONE);
  CHECK(rtcsdpt_m(1)->max_bps == RTCSDP_BW_NONE);
  CHECK(rtcsdpt_session_b("b=AS:200\r\n"));
  CHECK(rtcsdpt_o.ct_bps == RTCSDP_BW_NONE);
}

/* RFC 3556 2: bit/s, and a section's own value before the session's. */
static void test_rtcsdp_rtcp_bandwidth(void) {
  CHECK(rtcsdpt_video_b("b=RS:800\r\nb=RR:2400\r\n"));
  CHECK(rtcsdpt_m(1)->rs_bps == 800 && rtcsdpt_m(1)->rr_bps == 2400);
  CHECK(rtcsdpt_m(0)->rs_bps == RTCSDP_BW_NONE);
  CHECK(rtcsdpt_video_b("b=RR:0\r\n"));
  CHECK(rtcsdpt_m(1)->rr_bps == 0);
  CHECK(rtcsdpt_m(1)->rs_bps == RTCSDP_BW_NONE);
  CHECK(rtcsdpt_video_b("b=RR:0\r\n"));
  rtcsdpt_edit("s=-\r\n", "s=-\r\nb=RS:100\r\nb=RR:200\r\n");
  CHECK(rtcsdpt_parse());
  CHECK(rtcsdpt_m(0)->rs_bps == 100 && rtcsdpt_m(0)->rr_bps == 200);
  CHECK(rtcsdpt_m(1)->rs_bps == 100 && rtcsdpt_m(1)->rr_bps == 0);
}

static void test_rtcsdp_refuses_bad_b(void) {
  CHECK(!rtcsdpt_video_b("b=AS\r\n"));
  CHECK(!rtcsdpt_video_b("b=AS:\r\n"));
  CHECK(!rtcsdpt_video_b("b=AS:-1\r\n"));
  CHECK(!rtcsdpt_video_b("b=TIAS:1 2\r\n"));
  CHECK(!rtcsdpt_video_b("b=:5\r\n"));
}

/* RFC 8834 7.1. AS is the value RFC 9429 5.10 turns into TIAS again. */
static void test_rtcsdp_writes_our_limit(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_with("a=sendrecv", "a=sendrecv"));
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("b="));
  l.recv_bps[0] = 128000;
  l.recv_bps[1] = 2500000; /* the browser only receives there */
  l.recv_bps[2] = 1;       /* no media */
  CHECK(rtcsdpt_answer(&l));
  CHECK(rtcsdpt_has("10.1.2.3\r\nb=AS:152\r\nb=TIAS:128000\r\na=mid:a\r\n"));
  CHECK(rtcsdpt_count("b=") == 2);
  CHECK(152 * 950 - 16000 >= 128000 && 151 * 950 - 16000 < 128000);
  l.recv[0] = 0;
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("b="));
}

/* RFC 7587 6.1 */
static void test_rtcsdp_opus_parameters(void) {
  CHECK(rtcsdpt_with(
      "a=fmtp:111 stereo=1",
      "a=fmtp:111 minptime=10; MaxAverageBitrate=24000;maxplaybackrate=16000;"
      "stereo=1;max-fr=9"));
  CHECK(rtcsdpt_m(0)->opus_bps == 24000 && rtcsdpt_m(0)->opus_hz == 16000);
  CHECK(rtcsdpt_m(0)->opus_stereo == 1 && rtcsdpt_m(0)->max_fr == 0);
  CHECK(rtcsdpt_with("a=fmtp:111 stereo=1", "a=fmtp:111 sprop-stereo=1"));
  CHECK(rtcsdpt_m(0)->opus_bps == 0 && rtcsdpt_m(0)->opus_hz == 0);
  CHECK(rtcsdpt_m(0)->opus_stereo == 0);
  CHECK(rtcsdpt_with(
      "a=fmtp:111 stereo=1",
      "a=fmtp:111 stereo=x;maxaveragebitrate=;maxplaybackrate"));
  CHECK(rtcsdpt_m(0)->opus_bps == 0 && rtcsdpt_m(0)->opus_hz == 0);
  CHECK(rtcsdpt_with("a=fmtp:111 stereo=1", "a=fmtp:112 stereo=1"));
  CHECK(rtcsdpt_m(0)->opus_stereo == 0);
}

/* RFC 7587 6.1: "values outside the range 6000 to 510000 SHOULD be ignored",
 * also after one that counts. */
static void test_rtcsdp_opus_bitrate_range(void) {
  static const struct {
    const char* fmtp;
    u32         bps;
  } k[] = {
      {"maxaveragebitrate=5999", 0},
      {"maxaveragebitrate=6000", 6000},
      {"maxaveragebitrate=510000", 510000},
      {"maxaveragebitrate=510001", 0},
      {"maxaveragebitrate=0", 0},
      {"maxaveragebitrate=4294967295", 0},
      {"maxaveragebitrate=24000;maxaveragebitrate=100", 24000}};
  for (usz i = 0; i < sizeof k / sizeof *k; i++) {
    char a[80];
    snprintf(a, sizeof a, "a=fmtp:111 %s", k[i].fmtp);
    CHECK(rtcsdpt_with("a=fmtp:111 stereo=1", a));
    CHECK(rtcsdpt_m(0)->opus_bps == k[i].bps);
  }
}

/* RFC 7741 6.1 */
static void test_rtcsdp_vp8_parameters(void) {
  CHECK(rtcsdpt_with(
      "a=rtcp-fb:96 nack\r\n", "a=fmtp:96 max-fr=30;max-fs=3600\r\n"));
  CHECK(rtcsdpt_m(1)->max_fr == 30 && rtcsdpt_m(1)->max_fs == 3600);
  CHECK(rtcsdpt_m(1)->opus_bps == 0);
  CHECK(rtcsdpt_with("a=rtcp-fb:96 nack\r\n", "a=fmtp:96 max-fr=70000\r\n"));
  CHECK(rtcsdpt_m(1)->max_fr == 65535);
}

/* RFC 8866 6.4 */
static void test_rtcsdp_ptime(void) {
  CHECK(rtcsdpt_with("a=mid:a", "a=ptime:40\r\na=mid:a"));
  CHECK(rtcsdpt_m(0)->ptime == 40 && rtcsdpt_m(1)->ptime == 0);
  CHECK(rtcsdpt_with("a=mid:a", "a=ptime:2.5\r\na=mid:a"));
  CHECK(rtcsdpt_m(0)->ptime == 2);
  CHECK(rtcsdpt_with("a=mid:a", "a=ptime:4294967295\r\na=mid:a"));
  CHECK(rtcsdpt_m(0)->ptime == 65535);
  CHECK(!rtcsdpt_with("a=mid:a", "a=ptime:\r\na=mid:a"));
  CHECK(!rtcsdpt_with("a=mid:a", "a=ptime:x\r\na=mid:a"));
}

/* RFC 4585 4.2 */
static void test_rtcsdp_trr_int(void) {
  CHECK(rtcsdpt_m(1)->trr_ms == 0);
  CHECK(rtcsdpt_with("a=rtcp-fb:96 nack", "a=rtcp-fb:96 trr-int 5000"));
  CHECK(rtcsdpt_m(1)->trr_ms == 5000 && rtcsdpt_m(0)->trr_ms == 0);
  CHECK(rtcsdpt_with("a=rtcp-fb:96 nack", "a=rtcp-fb:* trr-int 100"));
  CHECK(rtcsdpt_m(1)->trr_ms == 100);
  CHECK(rtcsdpt_with("a=rtcp-fb:96 nack", "a=rtcp-fb:97 trr-int 100"));
  CHECK(rtcsdpt_m(1)->trr_ms == 0);
  CHECK(rtcsdpt_with("a=rtcp-fb:96 nack", "a=rtcp-fb:96 trr-int"));
  CHECK(rtcsdpt_m(1)->trr_ms == 0);
}

/* RFC 8888 6: one mechanism; ccfb for every payload type. */
static void test_rtcsdp_congestion_feedback(void) {
  rtcsdp_local l = rtcsdpt_local();
  l.fb           = 31;
  CHECK(rtcsdpt_with("a=rtcp-fb:96 nack", "a=rtcp-fb:96 goog-remb"));
  CHECK(rtcsdpt_m(1)->fb == RTCSDP_FB_REMB);
  CHECK(rtcsdpt_answer(&l) && rtcsdpt_has("\r\na=rtcp-fb:96 goog-remb\r\n"));
  CHECK(rtcsdpt_with(
      "a=rtcp-fb:96 nack",
      "a=rtcp-fb:96 goog-remb\r\na=rtcp-fb:96 transport-cc\r\n"
      "a=rtcp-fb:96 ack ccfb"));
  CHECK(rtcsdpt_answer(&l) && rtcsdpt_has("\r\na=rtcp-fb:* ack ccfb\r\n"));
  CHECK(!rtcsdpt_has("goog-remb") && !rtcsdpt_has("transport-cc"));
  l.fb = 0;
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("a=rtcp-fb"));
}

/* The section offers both lines; what of them counts and is answered. */
#define RTCSDPT_TCC_URI                        \
  "http://www.ietf.org/id/draft-holmer-rmcat-" \
  "transport-wide-cc-extensions-01"

static int rtcsdpt_tcc(const char* id, const char* fb) {
  static char to[300];
  snprintf(
      to, sizeof to, "a=extmap:%s " RTCSDPT_TCC_URI "\r\na=rtcp-fb:%s", id, fb);
  return rtcsdpt_with("a=rtcp-fb:96 nack", to);
}

static void test_rtcsdp_transport_wide(void) {
  static const char* const without[][2] = {
      {"3", "96 nack"},
      {"15", "96 transport-cc"},
      {"4100", "96 transport-cc"},
      {"3/sendonly", "96 transport-cc"},
      {"4", "96 transport-cc"},
      {"3", "97 transport-cc"}};
  rtcsdp_local l = rtcsdpt_local();
  l.fb           = 63;
  CHECK(rtcsdpt_tcc("3", "96 transport-cc\r\na=rtcp-fb:96 goog-remb"));
  CHECK(rtcsdpt_m(1)->tcc_ext == 3 && rtcsdpt_m(0)->tcc_ext == 0);
  CHECK(rtcsdpt_m(1)->fb == (RTCSDP_FB_TCC | RTCSDP_FB_REMB));
  CHECK(rtcsdpt_answer(&l));
  CHECK(rtcsdpt_count("\r\na=extmap:3 " RTCSDPT_TCC_URI "\r\n") == 1);
  CHECK(rtcsdpt_has("\r\na=rtcp-fb:96 transport-cc\r\n"));
  CHECK(rtcsdpt_has("\r\na=rtcp-fb:96 goog-remb\r\n"));
  l.fb = 31;
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("transport"));
  for (usz i = 0; i < sizeof without / sizeof *without; i++) {
    l.fb = 63;
    CHECK(rtcsdpt_tcc(without[i][0], without[i][1]));
    CHECK(!(rtcsdpt_m(1)->fb & RTCSDP_FB_TCC) && !rtcsdpt_m(1)->tcc_ext);
    CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("transport"));
  }
  CHECK(rtcsdpt_tcc("3", "* transport-cc\r\na=rtcp-fb:* ack ccfb"));
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("transport"));
}

static int rtcsdpt_group(const char* lines) {
  static char to[200];
  snprintf(to, sizeof to, "%sm=audio", lines);
  return rtcsdpt_with("m=audio", to);
}

/* RFC 9429 5.3.1, and its example */
static void test_rtcsdp_lip_sync(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_with("m=audio", "m=audio"));
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has(":LS"));
  CHECK(rtcsdpt_group("a=group:LS a v\r\n"));
  CHECK(rtcsdpt_answer(&l)); /* no streams: as offered */
  CHECK(rtcsdpt_has("a=group:BUNDLE a v d\r\na=group:LS a v\r\na=ice-lite"));
  l.msid[0] = wired_span_cstr("ms2 t1");
  l.msid[1] = wired_span_cstr("ms2 t2");
  CHECK(rtcsdpt_answer(&l) && rtcsdpt_has("a=group:LS a v\r\n"));
  l.msid[1] = wired_span_cstr("ms2b");
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has(":LS"));
  l.msid[1] = wired_span_cstr("- t2");
  CHECK(rtcsdpt_answer(&l) && rtcsdpt_has("a=group:LS a v\r\n"));
  l.msid[1] = wired_span_cstr("ms2b");
  l.ssrc[0] = 0; /* not sent: in no stream */
  CHECK(rtcsdpt_answer(&l) && rtcsdpt_has("a=group:LS a v\r\n"));
}

/* Only sections that are taken and carry media (RFC 5888 9.2), each once. */
static void test_rtcsdp_lip_sync_members(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_group("a=group:LS d a nobody a\r\na=group:LS v v a\r\n"));
  CHECK(rtcsdpt_answer(&l) && rtcsdpt_count("group:LS") == 1);
  CHECK(rtcsdpt_has("a=group:LS a v\r\n"));
  CHECK(rtcsdpt_group(
      "a=group:LS a v\r\na=group:LS a v\r\na=group:LS a v\r\n"
      "a=group:LS a v\r\na=group:LS a v\r\n"));
  CHECK(rtcsdpt_o.ls_n == RTCSDP_LS_MAX);
  CHECK(rtcsdpt_answer(&l));
  CHECK(rtcsdpt_count("group:LS") == RTCSDP_LS_MAX);
  CHECK(rtcsdpt_group("a=group:LS a v\r\n"));
  rtcsdpt_edit("VP8/90000", "VP9/90000");
  CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l) && !rtcsdpt_has(":LS"));
}

/* The MID extension offered as id in the audio and video sections. */
static int rtcsdpt_ext(const char* id, const char* more) {
  char to[500];
  snprintf(to, sizeof to, "a=extmap:%s " RTCSDPT_MID_URI "\r\n%s", id, more);
  rtcsdpt_load(rtcsdpt_base);
  for (int i = 0; i < 2; i++) {
    rtcsdpt_edit("a=extmap:4 " RTCSDPT_MID_URI "\r\n", to);
  }
  return rtcsdpt_parse();
}

/* RFC 8285 7 */
static void test_rtcsdp_remaps_extended_ids(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_ext(
      "4096",
      "a=extmap:1 urn:x\r\na=extmap:3 urn:y\r\na=extmap:4096 urn:z"
      "\r\n"));
  CHECK(rtcsdpt_m(0)->mid_ext == 2 && rtcsdpt_m(1)->mid_ext == 2);
  CHECK(rtcsdpt_m(0)->ok && rtcsdpt_m(1)->ok);
  CHECK(rtcsdpt_answer(&l));
  CHECK(rtcsdpt_count("a=extmap:2 " RTCSDPT_MID_URI "\r\n") == 2);
  CHECK(rtcsdpt_count("a=extmap:") == 2);
  CHECK(rtcsdpt_ext("4351", "") && rtcsdpt_m(0)->mid_ext == 1);
  CHECK(rtcsdpt_ext("4095", "") && rtcsdpt_m(0)->mid_ext == 0);
  CHECK(rtcsdpt_ext("4352", "") && rtcsdpt_m(0)->mid_ext == 0);
}

static void test_rtcsdp_no_extension_id_left(void) {
  char more[400];
  usz  n = 0;
  for (unsigned i = 1; i <= 14; i++) {
    n += (usz)snprintf(more + n, sizeof more - n, "a=extmap:%u urn:e\r\n", i);
  }
  CHECK(rtcsdpt_ext("4096", more) && rtcsdpt_m(0)->mid_ext == 0);
}

/* RFC 8839 5.5, 5.6 */
static void test_rtcsdp_ice_options(void) {
  CHECK(rtcsdpt_with("m=audio", "a=ice-options:trickle\r\nm=audio"));
  CHECK(wired_span_eq_cstr(rtcsdpt_o.ice_options, "trickle"));
  CHECK(rtcsdpt_o.ice_pacing == 50);
  rtcsdpt_edit("a=mid:a", "a=ice-options:ice2 trickle\r\na=mid:a");
  rtcsdpt_edit("m=audio", "a=ice-pacing:20\r\nm=audio");
  CHECK(rtcsdpt_parse());
  CHECK(wired_span_eq_cstr(rtcsdpt_o.ice_options, "ice2 trickle"));
  CHECK(rtcsdpt_o.ice_pacing == 20);
  CHECK(!rtcsdpt_with("m=audio", "a=ice-pacing:\r\nm=audio"));
  CHECK(!rtcsdpt_with("m=audio", "a=ice-pacing:01234567890\r\nm=audio"));
}

void test_rtcsdp_limits(void) {
  test_rtcsdp_send_limit();
  test_rtcsdp_session_limit();
  test_rtcsdp_rtcp_bandwidth();
  test_rtcsdp_refuses_bad_b();
  test_rtcsdp_writes_our_limit();
  test_rtcsdp_opus_parameters();
  test_rtcsdp_opus_bitrate_range();
  test_rtcsdp_vp8_parameters();
  test_rtcsdp_ptime();
  test_rtcsdp_trr_int();
  test_rtcsdp_congestion_feedback();
  test_rtcsdp_transport_wide();
  test_rtcsdp_lip_sync();
  test_rtcsdp_lip_sync_members();
  test_rtcsdp_remaps_extended_ids();
  test_rtcsdp_no_extension_id_left();
  test_rtcsdp_ice_options();
}
