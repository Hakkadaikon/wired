#include "app/webrtc/sdp/rtcsdp.h"

#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "rtcsdp_offers.h"
#include "test.h"

/* The SDP answerer against the offers of Chrome 159 and Firefox 152, and
 * against a small hand-written offer edited one line at a time. The two
 * expected answers below are what both browsers took with
 * setRemoteDescription() and then connected ICE with.
 *
 * Test list: both browsers' offers; the exact answer; the room shape (3
 * audio, 6 video, data) with every direction; sections answered with port 0;
 * the tagged section; what the transport may inherit; offers refused as a
 * whole; malformed lines, one per grammar; published flaws of other parsers;
 * every truncation of a real offer; the writer's limits. */

#define RTCSDPT_FP_A                  \
  "00:01:02:03:04:05:06:07:08:09:0A:" \
  "0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1F"
#define RTCSDPT_FP_X                  \
  "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:" \
  "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB"
#define RTCSDPT_MID_URI "urn:ietf:params:rtp-hdrext:sdes:mid"

static const char rtcsdpt_base[] =
    "v=0\r\no=- 42 7 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
    "a=group:BUNDLE a v d\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 0 111 112\r\nc=IN IP4 0.0.0.0\r\n"
    "a=mid:a\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789012345678901\r\n"
    "a=fingerprint:sha-256 " RTCSDPT_FP_A
    "\r\na=setup:actpass\r\na=rtcp-mux\r\na=sendrecv\r\n"
    "a=extmap:4 " RTCSDPT_MID_URI
    "\r\na=rtpmap:111 opus/48000/2\r\na=fmtp:111 stereo=1\r\n"
    "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\n"
    "a=mid:v\r\na=rtcp-mux\r\na=recvonly\r\na=extmap:4 " RTCSDPT_MID_URI
    "\r\na=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack\r\n"
    "a=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n"
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
    "c=IN IP4 0.0.0.0\r\na=mid:d\r\na=sctp-port:5001\r\n";

/* t= with a whole transport at the session level. */
static const char rtcsdpt_session[] =
    "t=0 0\r\na=ice-ufrag:sess\r\na=ice-pwd:ssssssssssssssssssssss\r\n"
    "a=setup:actpass\r\na=fingerprint:SHA-256 " RTCSDPT_FP_X "\r\n";

static char         rtcsdpt_buf[RTCSDP_OFFER_MAX + 64];
static usz          rtcsdpt_n;
static rtcsdp_offer rtcsdpt_o;
static u8           rtcsdpt_out[RTCSDP_ANSWER_MAX];
static wired_obuf   rtcsdpt_ans;

static void rtcsdpt_load(const char* s) {
  rtcsdpt_n = wired_cstr_len(s);
  bytes_memcpy(rtcsdpt_buf, s, rtcsdpt_n);
}

static int rtcsdpt_at(const char* p, usz n, const char* lit) {
  return n >= wired_cstr_len(lit) &&
         wired_span_eq_cstr(
             wired_span_of((const u8*)p, wired_cstr_len(lit)), lit);
}

/* Offset of lit in p[0..n), or n. */
static usz rtcsdpt_find(const char* p, usz n, const char* lit) {
  usz i = 0;
  while (i < n && !rtcsdpt_at(p + i, n - i, lit)) {
    i++;
  }
  return i;
}

/* Replace the first from in the loaded offer by to. */
static void rtcsdpt_edit(const char* from, const char* to) {
  static char tail[RTCSDP_OFFER_MAX + 64];
  usz         f = wired_cstr_len(from), t = wired_cstr_len(to);
  usz         at   = rtcsdpt_find(rtcsdpt_buf, rtcsdpt_n, from);
  usz         rest = rtcsdpt_n - at - f;
  CHECK(at < rtcsdpt_n);
  bytes_memcpy(tail, rtcsdpt_buf + at + f, rest);
  bytes_memcpy(rtcsdpt_buf + at, to, t);
  bytes_memcpy(rtcsdpt_buf + at + t, tail, rest);
  rtcsdpt_n = at + t + rest;
}

static int rtcsdpt_parse(void) {
  return rtcsdp_parse_offer(
      wired_span_of((const u8*)rtcsdpt_buf, rtcsdpt_n), &rtcsdpt_o);
}

/* The base offer with one edit. */
static int rtcsdpt_with(const char* from, const char* to) {
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit(from, to);
  return rtcsdpt_parse();
}

static rtcsdp_local rtcsdpt_local(void) {
  rtcsdp_local l = {
      .sess_id   = 123456789,
      .sess_ver  = 1,
      .ufrag     = wired_span_cstr("uuuuuuuu"),
      .pwd       = wired_span_cstr("pppppppppppppppppppppppp"),
      .cname     = wired_span_cstr("wired"),
      .tls_id    = wired_span_cstr("abcdefghijklmnopqrstuvwx"),
      .cand_n    = 2,
      .cand      = {{{10, 1, 2, 3}, 4433, 0}, {{[15] = 1}, 4433, 1}},
      .fb        = 15,
      .sctp_port = 5000,
      .max_msg   = 65536};
  bytes_memset(l.fp, 0xab, 32);
  for (u32 i = 0; i < RTCSDP_MEDIA_MAX; i++) {
    l.ssrc[i] = 1000 + i;
    l.recv[i] = 1;
  }
  return l;
}

static int rtcsdpt_answer(const rtcsdp_local* l) {
  rtcsdpt_ans = obuf_of(rtcsdpt_out, sizeof rtcsdpt_out);
  return rtcsdp_write_answer(&rtcsdpt_o, l, &rtcsdpt_ans);
}

static int rtcsdpt_has(const char* lit) {
  const char* p = (const char*)rtcsdpt_out;
  return rtcsdpt_find(p, rtcsdpt_ans.len, lit) < rtcsdpt_ans.len;
}

static usz rtcsdpt_count(const char* lit) {
  const char* p = (const char*)rtcsdpt_out;
  usz         n = 0;
  for (usz i = 0; i < rtcsdpt_ans.len; i++) {
    n += (usz)rtcsdpt_at(p + i, rtcsdpt_ans.len - i, lit);
  }
  return n;
}

/* ---- real offers ---- */

static void rtcsdpt_check_media(usz i, u8 kind, u8 pt, u8 fb, u8 ssrcs) {
  const rtcsdp_media* m = &rtcsdpt_o.m[i];
  CHECK(m->ok && m->kind == kind && m->pt == pt && m->fb == fb);
  CHECK(m->ssrc_n == ssrcs && m->dir == RTCSDP_SENDRECV);
}

static void test_rtcsdp_reads_chrome(void) {
  static const u8 fp[4] = {0x85, 0xe2, 0x21, 0xc3};
  rtcsdpt_load(rtcsdpt_chrome);
  CHECK(rtcsdpt_parse());
  CHECK(rtcsdpt_o.n == 3 && rtcsdpt_o.tag == 0 && rtcsdpt_o.mux);
  CHECK(rtcsdpt_o.sess_id == 5942553871799913099ull);
  CHECK(rtcsdpt_o.sess_ver == 2);
  CHECK(wired_span_eq_cstr(rtcsdpt_o.timing, "0 0"));
  CHECK(wired_span_eq_cstr(rtcsdpt_o.ufrag, "mdw3"));
  CHECK(wired_span_eq_cstr(rtcsdpt_o.pwd, "erYST4O+vs+ertQQu8kNllrN"));
  CHECK(bytes_span_eq(wired_span_of(rtcsdpt_o.fp, 4), wired_span_of(fp, 4)));
  CHECK(rtcsdpt_o.fp[31] == 0x8d && rtcsdpt_o.tls_id.n == 0);
  rtcsdpt_check_media(0, RTCSDP_AUDIO, 111, 0, 1);
  rtcsdpt_check_media(1, RTCSDP_VIDEO, 96, 7, 2);
  CHECK(rtcsdpt_o.m[0].mid_ext == 4 && rtcsdpt_o.m[1].mid_ext == 4);
  CHECK(rtcsdpt_o.m[0].rsize && rtcsdpt_o.m[1].rsize);
  CHECK(rtcsdpt_o.m[0].ssrc[0] == 3249303081u);
  CHECK(rtcsdpt_o.m[1].ssrc[0] == 3417577497u);
  CHECK(rtcsdpt_o.m[1].ssrc[1] == 4002398871u); /* RTX */
  CHECK(wired_span_eq_cstr(rtcsdpt_o.m[0].fmtp, "minptime=10;useinbandfec=1"));
  CHECK(rtcsdpt_o.m[2].ok && rtcsdpt_o.m[2].kind == RTCSDP_DATA);
  CHECK(rtcsdpt_o.sctp_port == 5000 && rtcsdpt_o.max_msg == 262144);
}

/* Firefox: a=fingerprint at the session level, and a=rtcp-fb and a=fmtp
 * ahead of the a=rtpmap they belong to. */
static void test_rtcsdp_reads_firefox(void) {
  rtcsdpt_load(rtcsdpt_firefox);
  CHECK(rtcsdpt_parse());
  CHECK(rtcsdpt_o.fp[0] == 0x69 && rtcsdpt_o.fp[31] == 0x5a);
  CHECK(wired_span_eq_cstr(rtcsdpt_o.ufrag, "286a3176"));
  rtcsdpt_check_media(0, RTCSDP_AUDIO, 109, 0, 1);
  rtcsdpt_check_media(1, RTCSDP_VIDEO, 120, 7, 2);
  CHECK(rtcsdpt_o.m[0].mid_ext == 3 && rtcsdpt_o.m[1].mid_ext == 3);
  CHECK(!rtcsdpt_o.m[0].rsize && rtcsdpt_o.m[1].rsize);
  CHECK(wired_span_eq_cstr(rtcsdpt_o.m[1].fmtp, "max-fs=12288;max-fr=60"));
  CHECK(rtcsdpt_o.max_msg == 1073741823);
}

#define RTCSDPT_HEAD                                             \
  "v=0\r\no=- 123456789 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n"    \
  "a=group:BUNDLE 0 1 2\r\na=ice-lite\r\na=ice-options:ice2\r\n" \
  "a=fingerprint:sha-256 " RTCSDPT_FP_X "\r\n"
/* In every section: Firefox 152 takes no other answer to an ICE restart. */
#define RTCSDPT_CRED \
  "a=ice-ufrag:uuuuuuuu\r\na=ice-pwd:pppppppppppppppppppppppp\r\n"
#define RTCSDPT_TRANSPORT                                            \
  RTCSDPT_CRED                                                       \
  "a=fingerprint:sha-256 " RTCSDPT_FP_X                              \
  "\r\na=setup:passive\r\n"                                          \
  "a=candidate:1 1 udp 2130706431 10.1.2.3 4433 typ host\r\n"        \
  "a=candidate:2 1 udp 2130706175 0:0:0:0:0:0:0:1 4433 typ host\r\n" \
  "a=end-of-candidates\r\n"

/* RFC 9429 5.3.1, RFC 9143 7.3, RFC 8839 4.3.2, RFC 8842 5.3. */
static void test_rtcsdp_answer_chrome_took(void) {
  rtcsdp_local l = rtcsdpt_local();
  rtcsdpt_load(rtcsdpt_chrome);
  l.msid[0] = wired_span_cstr("room cam");
  CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l));
  CHECK(wired_span_eq_cstr(
      wired_span_of(rtcsdpt_out, rtcsdpt_ans.len), RTCSDPT_HEAD
      "m=audio 4433 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 "
      "10.1.2.3\r\na=mid:0\r\n" RTCSDPT_TRANSPORT
      "a=rtcp-mux\r\na=rtcp-rsize\r\na=sendrecv\r\na=extmap:4 " RTCSDPT_MID_URI
      "\r\na=rtpmap:111 opus/48000/2\r\na=fmtp:111 useinbandfec=1;usedtx=0\r\n"
      "a=ptime:20\r\na=maxptime:20\r\n"
      "a=msid:room cam\r\na=ssrc:1000 cname:wired\r\n"
      "m=video 4433 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 "
      "10.1.2.3\r\na=mid:1\r\n" RTCSDPT_CRED
      "a=rtcp-mux\r\na=rtcp-rsize\r\na=sendrecv\r\na=extmap:4 " RTCSDPT_MID_URI
      "\r\na=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack\r\n"
      "a=rtcp-fb:96 nack pli\r\na=rtcp-fb:96 ccm fir\r\n"
      "a=msid:-\r\na=ssrc:1001 cname:wired\r\n"
      "m=application 4433 UDP/DTLS/SCTP webrtc-datachannel\r\n"
      "c=IN IP4 10.1.2.3\r\na=mid:2\r\n" RTCSDPT_CRED
      "a=sctp-port:5000\r\n"
      "a=max-message-size:65536\r\n"));
}

/* ---- directions and the room's shape ---- */

/* RFC 3264 6.1: ours is the offered one mirrored, cut to what we want. Rows:
 * offered direction; columns: nothing, send, receive, both. */
static void test_rtcsdp_direction_is_the_mirror_cut_to_our_wish(void) {
  static const char* const offered[4] = {
      "a=inactive\r\n", "a=sendonly\r\n", "a=recvonly\r\n", "a=sendrecv\r\n"};
  static const u8 want[4][4] = {
      {0, 0, 0, 0}, {0, 0, 2, 2}, {0, 1, 0, 1}, {0, 1, 2, 3}};
  for (u32 o = 0; o < 4; o++) {
    CHECK(rtcsdpt_with("a=sendrecv\r\n", offered[o]));
    for (u32 w = 0; w < 4; w++) {
      rtcsdp_local l = rtcsdpt_local();
      l.ssrc[0]      = w & RTCSDP_SEND ? 77 : 0;
      l.recv[0]      = (w & RTCSDP_RECV) != 0;
      CHECK(rtcsdp_dir(&rtcsdpt_o, &l, 0) == want[o][w]);
      CHECK(rtcsdpt_answer(&l));
      CHECK(rtcsdpt_has(offered[want[o][w]]));
      CHECK(rtcsdpt_has("a=ssrc:77 ") == (want[o][w] & 1));
    }
  }
  /* RFC 8841 9.2: a data section has no direction; a section without one is
   * sendrecv, unless the session says otherwise (RFC 8866 6.7) */
  {
    rtcsdp_local l = rtcsdpt_local();
    CHECK(rtcsdp_dir(&rtcsdpt_o, &l, 2) == 0);
  }
  CHECK(rtcsdpt_with("a=sendrecv\r\n", "") && rtcsdpt_o.m[0].dir == 3);
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("a=sendrecv\r\n", "");
  rtcsdpt_edit("a=group", "a=sendonly\r\na=group");
  CHECK(rtcsdpt_parse() && rtcsdpt_o.m[0].dir == RTCSDP_SEND);
  CHECK(rtcsdpt_o.m[1].dir == RTCSDP_RECV);
}

static void rtcsdpt_add(const char* s) {
  bytes_memcpy(rtcsdpt_buf + rtcsdpt_n, s, wired_cstr_len(s));
  rtcsdpt_n += wired_cstr_len(s);
}

/* n video sections after the base, mids A, B, ... all in the group. */
static void rtcsdpt_many(u32 n) {
  char group[]      = "BUNDLE a v d A B C D E F G H I J K L M N";
  group[12 + 2 * n] = 0;
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("BUNDLE a v d", group);
  for (u32 i = 0; i < n; i++) {
    char mid[] = "a=mid:A\r\n";
    mid[6]     = (char)('A' + i);
    rtcsdpt_add("m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n");
    rtcsdpt_add(mid);
    rtcsdpt_add("a=bundle-only\r\na=rtcp-mux\r\na=rtcp-rsize\r\na=extmap:4 ");
    rtcsdpt_add(RTCSDPT_MID_URI "\r\na=rtpmap:96 VP8/90000\r\n");
    rtcsdpt_add("a=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\n");
    rtcsdpt_add("a=rtcp-fb:96 ccm fir\r\na=rtcp-fb:* ack ccfb\r\n");
  }
}

/* RTCSDP_MEDIA_MAX sections, each with its own SSRC, fit one answer; one
 * more refuses the offer (RFC 8866 9). a=bundle-only sections have port 0 and
 * are taken all the same (RFC 9143 6), without the line in the answer. */
static void test_rtcsdp_takes_as_many_sections_as_it_says(void) {
  rtcsdp_local l = rtcsdpt_local();
  rtcsdpt_many(RTCSDP_MEDIA_MAX - 3);
  CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l));
  CHECK(rtcsdpt_count("\r\nm=") == RTCSDP_MEDIA_MAX);
  CHECK(rtcsdpt_has("BUNDLE a v d A B C D E F G H I J K L M\r\n"));
  CHECK(rtcsdpt_has("a=ssrc:1000 ") && rtcsdpt_has("a=ssrc:1015 "));
  CHECK(!rtcsdpt_has(" 0 UDP") && !rtcsdpt_has("bundle-only"));
  CHECK(rtcsdpt_has("a=rtcp-fb:* ack ccfb\r\n")); /* RFC 8888 6 */
  CHECK(rtcsdpt_count("a=candidate:") == 2);
  CHECK(rtcsdpt_ans.len < RTCSDP_ANSWER_MAX - 1000);
  rtcsdpt_many(RTCSDP_MEDIA_MAX - 2);
  CHECK(!rtcsdpt_parse());
}

/* ---- sections answered with port 0 ---- */

static const struct {
  const char *from, *to;
  usz         section; /* the one that is not taken */
} rtcsdpt_rejects[] = {
    /* no codec we have (RFC 3264 6.1), and near misses of Opus and VP8 */
    {"VP8/90000", "H264/90000", 1},
    {"VP8/90000", "VP8/48000", 1},
    {"opus/48000/2", "opus/48000", 0},
    {"opus/48000/2", "opus/48000/1", 0},
    {"opus/48000/2", "opus/0/2", 0}, /* GHSA-7x8g-jh6g-96w5 */
    /* a profile or a media type we do not serve */
    {"m=video 9 UDP/TLS/RTP/SAVPF", "m=video 9 UDP/UDPTL", 1},
    {"m=video", "m=text", 1},
    /* disabled by the offer (RFC 3264 8.2) */
    {"m=video 9", "m=video 0", 1},
    {"m=video 9", "m=video 0/2", 1},
    /* outside the BUNDLE group, or without a mid (RFC 9429 5.3.1) */
    {"BUNDLE a v d", "BUNDLE a d", 1},
    {"a=mid:v\r\n", "", 1},
    {"a=mid:v\r\n", "a=mid:12345678901234567\r\n", 1},
    /* the data section: format, port 0 (RFC 8841 4.3, 10.3) */
    {"webrtc-datachannel", "webrtc-datachannel x", 2},
    {"webrtc-datachannel", "other", 2},
    {"sctp-port:5001", "sctp-port:0", 2},
    /* one payload type with two meanings, two IDs of the MID extension, two
     * profiles (RFC 9143 9.1, 9.1.1) */
    {"SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\na=mid:v\r\na=rtcp-mux\r\n"
     "a=recvonly\r\na=extmap:4 " RTCSDPT_MID_URI "\r\na=rtpmap:96 ",
     "SAVPF 111 96 97\r\na=mid:v\r\na=rtcp-mux\r\na=extmap:4 " RTCSDPT_MID_URI
     "\r\na=rtpmap:111 ",
     1},
    {"a=recvonly\r\na=extmap:4", "a=extmap:5", 1},
    {"m=video 9 UDP/TLS/RTP/SAVPF", "m=video 9 UDP/TLS/RTP/SAVP", 1},
};

/* With a transport at the session level, so that any section can be tagged. */
static void test_rtcsdp_rejects_one_section(void) {
  rtcsdp_local l = rtcsdpt_local();
  for (usz i = 0; i < sizeof rtcsdpt_rejects / sizeof *rtcsdpt_rejects; i++) {
    int ok;
    rtcsdpt_load(rtcsdpt_base);
    rtcsdpt_edit("t=0 0\r\n", rtcsdpt_session);
    rtcsdpt_edit(rtcsdpt_rejects[i].from, rtcsdpt_rejects[i].to);
    ok = rtcsdpt_parse();
    CHECK(ok && rtcsdpt_answer(&l));
    for (usz k = 0; ok && k < 3; k++) {
      CHECK(rtcsdpt_o.m[k].ok == (k != rtcsdpt_rejects[i].section));
    }
    CHECK(rtcsdpt_count("\r\nm=") == 3);
  }
}

/* RFC 3264 6, RFC 9143 7.3.3: port 0, the same profile and one format, the
 * mid outside the group; nothing else. */
static void test_rtcsdp_rejected_section_is_written_bare(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_with("VP8/90000", "H264/90000") && rtcsdpt_answer(&l));
  CHECK(rtcsdpt_has("a=group:BUNDLE a d\r\n"));
  CHECK(rtcsdpt_has(
      "m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 10.1.2.3\r\na=mid:v\r\n"
      "m=application 4433 "));
}

/* RFC 9143 7.3.1: the group's first usable section carries the transport.
 * Rejecting the audio moves it on, so the next one needs credentials. */
static void test_rtcsdp_tags_the_first_usable_section(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(!rtcsdpt_with("opus/48000/2", "opus/48000")); /* none in video */
  rtcsdpt_edit(
      "a=mid:v\r\n",
      "a=mid:v\r\na=ice-ufrag:VVVV\r\n"
      "a=ice-pwd:vvvvvvvvvvvvvvvvvvvvvvvv\r\na=setup:active\r\n"
      "a=fingerprint:sha-256 " RTCSDPT_FP_X "\r\n");
  CHECK(rtcsdpt_parse() && rtcsdpt_o.tag == 1 && rtcsdpt_answer(&l));
  CHECK(wired_span_eq_cstr(rtcsdpt_o.ufrag, "VVVV") && rtcsdpt_o.fp[0] == 0xab);
  CHECK(rtcsdpt_has("a=group:BUNDLE v d\r\n"));
  CHECK(rtcsdpt_has("a=mid:v\r\na=ice-ufrag:uuuuuuuu\r\n"));
  CHECK(rtcsdpt_count("a=ice-ufrag:") == 2); /* not the rejected audio */
  CHECK(rtcsdpt_count("a=setup:passive") == 1);
}

/* The group's order decides, not the sections' (RFC 9143 7.3.1); a tagged
 * data section writes a=rtcp-mux too (9.3.1.2). */
static void test_rtcsdp_tag_follows_the_group_order(void) {
  rtcsdp_local l = rtcsdpt_local();
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("BUNDLE a v d", "BUNDLE d a v");
  rtcsdpt_edit("a=ice-ufrag:abcd\r\na=ice-pwd:0123456789012345678901\r\n", "");
  rtcsdpt_edit("t=0 0\r\n", rtcsdpt_session);
  CHECK(rtcsdpt_parse() && rtcsdpt_o.tag == 2 && rtcsdpt_answer(&l));
  CHECK(wired_span_eq_cstr(rtcsdpt_o.ufrag, "sess") && rtcsdpt_o.fp[0] == 0xab);
  CHECK(rtcsdpt_has("a=group:BUNDLE d a v\r\n"));
  CHECK(
      rtcsdpt_has("a=end-of-candidates\r\na=rtcp-mux\r\na=sctp-port:5000\r\n"));
}

/* A clash is settled for the tagged section, also against an earlier one. */
static void test_rtcsdp_tagged_section_wins_a_clash(void) {
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("BUNDLE a v d", "BUNDLE v a d");
  rtcsdpt_edit("t=0 0\r\n", rtcsdpt_session);
  rtcsdpt_edit("m=audio 9 UDP/TLS/RTP/SAVPF", "m=audio 9 UDP/TLS/RTP/SAVP");
  CHECK(rtcsdpt_parse() && rtcsdpt_o.tag == 1);
  CHECK(!rtcsdpt_o.m[0].ok && rtcsdpt_o.m[1].ok && rtcsdpt_o.m[2].ok);
}

/* RTCSDP_MID_MAX characters are taken, one more is not. */
static void test_rtcsdp_mid_length(void) {
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("BUNDLE a v d", "BUNDLE a 1234567890123456 d");
  rtcsdpt_edit("a=mid:v", "a=mid:1234567890123456");
  CHECK(rtcsdpt_parse() && rtcsdpt_o.m[1].ok);
  rtcsdpt_edit("3456 d", "34567 d");
  rtcsdpt_edit("a=mid:1234567890123456", "a=mid:12345678901234567");
  CHECK(rtcsdpt_parse() && !rtcsdpt_o.m[1].ok && rtcsdpt_o.m[0].ok);
}

/* Only the first data section: one association per DTLS connection. */
static void test_rtcsdp_second_data_section_is_rejected(void) {
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("BUNDLE a v d", "BUNDLE a v d e");
  rtcsdpt_add(
      "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
      "a=mid:e\r\na=sctp-port:6000\r\n");
  CHECK(rtcsdpt_parse() && rtcsdpt_o.m[2].ok && !rtcsdpt_o.m[3].ok);
  CHECK(rtcsdpt_o.sctp_port == 5001);
}

/* ---- payload types and feedback ---- */

/* RFC 8866 5.14: names compare without case, and the order of m= decides
 * between two payload types of one codec. */
static void test_rtcsdp_picks_the_preferred_payload_type(void) {
  CHECK(rtcsdpt_with(
      "a=rtpmap:111 opus/48000/2\r\n",
      "a=rtpmap:112 OPUS/48000/2\r\na=rtpmap:111 Opus/48000/2\r\n"));
  CHECK(rtcsdpt_o.m[0].pt == 111);
  CHECK(wired_span_eq_cstr(rtcsdpt_o.m[0].fmtp, "stereo=1"));
  CHECK(rtcsdpt_with(
      "a=rtpmap:111 opus/48000/2\r\n",
      "a=rtpmap:111 opus/48000/2\r\na=rtpmap:112 opus/48000/2\r\n"));
  CHECK(rtcsdpt_o.m[0].pt == 111);
  CHECK(rtcsdpt_with("111 opus/48000/2", "112 opus/48000/2"));
  CHECK(rtcsdpt_o.m[0].pt == 112 && rtcsdpt_o.m[0].fmtp.n == 0);
}

/* RFC 5761 4: 64 to 95 look like RTCP on a shared port. The format is passed
 * over, and the section is lost only when it has no other. */
static void test_rtcsdp_passes_over_rtcp_payload_types(void) {
  static const struct {
    const char *fmts, *map;
    u8          pt; /* 0 = the section is not taken */
  } t[] = {
      {"SAVPF 63 97", "a=rtpmap:63 VP8/90000\r\n", 63},
      {"SAVPF 64 97", "a=rtpmap:64 VP8/90000\r\n", 0},
      {"SAVPF 95 97", "a=rtpmap:95 VP8/90000\r\n", 0},
      {"SAVPF 72 96 97", "a=rtpmap:72 VP8/90000\r\na=rtpmap:96 VP8/90000\r\n",
       96},
  };
  rtcsdp_local l = rtcsdpt_local();
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    rtcsdpt_load(rtcsdpt_base);
    rtcsdpt_edit("SAVPF 96 97", t[i].fmts);
    rtcsdpt_edit("a=rtpmap:96 VP8/90000\r\n", t[i].map);
    rtcsdpt_edit("apt=96", "x=y");
    CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l));
    CHECK(rtcsdpt_o.m[0].ok && rtcsdpt_o.m[1].ok == (t[i].pt != 0));
    CHECK(rtcsdpt_o.m[1].pt == t[i].pt);
    CHECK(rtcsdpt_count("VP8/90000") == (t[i].pt != 0));
    CHECK(!rtcsdpt_has("a=rtpmap:72"));
  }
}

/* RFC 9143 9.3.1.2: in the tagged section of the answer when the offer's
 * tagged section has it, and nowhere else. */
static void test_rtcsdp_repeats_mux_only(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_with("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=rtcp-mux-only\r\n"));
  CHECK(rtcsdpt_answer(&l));
  CHECK(rtcsdpt_has("a=rtcp-mux-only\r\na=rtcp-mux\r\n"));
  CHECK(rtcsdpt_count("rtcp-mux-only") == 1);
  CHECK(rtcsdpt_with(
      "a=rtcp-mux\r\na=recvonly\r\n",
      "a=rtcp-mux\r\na=rtcp-mux-only\r\na=recvonly\r\n"));
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("rtcp-mux-only"));
}

/* RFC 8866 5.11, 5.12: z= and k= are read past, and never written. */
static void test_rtcsdp_drops_zone_and_key_lines(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_with(
      "t=0 0\r\n", "t=0 0\r\nz=2882844526 -1h 2898848070 0\r\nk=clear:x\r\n"));
  CHECK(rtcsdpt_answer(&l));
  CHECK(!rtcsdpt_has("\r\nz=") && !rtcsdpt_has("\r\nk="));
  CHECK(rtcsdpt_with(
      "c=IN IP4 0.0.0.0\r\na=mid:a",
      "c=IN IP4 0.0.0.0\r\nk=prompt\r\na=mid:a"));
  CHECK(rtcsdpt_answer(&l) && !rtcsdpt_has("\r\nk="));
}

/* RFC 4585 4.2: "*" counts, unknown types and other payload types do not; the
 * answer only takes away. */
static void test_rtcsdp_feedback_is_an_intersection(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_with(
      "a=rtcp-fb:96 nack\r\n",
      "a=rtcp-fb:* nack\r\na=rtcp-fb:97 nack pli\r\na=rtcp-fb:96 NACK PLI\r\n"
      "a=rtcp-fb:96 nack x\r\na=rtcp-fb:96 goog-remb\r\n"
      "a=rtcp-fb:96 ccm fir\r\n"));
  CHECK(rtcsdpt_o.m[1].fb == (RTCSDP_FB_NACK | RTCSDP_FB_FIR));
  l.fb = RTCSDP_FB_NACK | RTCSDP_FB_PLI;
  CHECK(rtcsdpt_answer(&l));
  CHECK(rtcsdpt_count("a=rtcp-fb:") == 1);
  CHECK(rtcsdpt_has("a=rtcp-fb:96 nack\r\n"));
}

/* An ID the one-byte form cannot carry, or one only for a direction, leaves
 * the extension out (RFC 8285 4.2, 7). */
static void test_rtcsdp_mid_extension_id(void) {
  rtcsdp_local l = rtcsdpt_local();
  CHECK(rtcsdpt_with("a=extmap:4 ", "a=extmap:14 "));
  CHECK(rtcsdpt_o.m[0].mid_ext == 14);
  CHECK(rtcsdpt_with("a=extmap:4 ", "a=extmap:15 "));
  CHECK(rtcsdpt_o.m[0].mid_ext == 0 && rtcsdpt_answer(&l));
  CHECK(!rtcsdpt_has("a=extmap"));
  CHECK(rtcsdpt_with("a=extmap:4 ", "a=extmap:4/recvonly "));
  CHECK(rtcsdpt_o.m[0].mid_ext == 0);
}

static void test_rtcsdp_ssrcs_are_distinct_and_bounded(void) {
  CHECK(rtcsdpt_with(
      "a=rtpmap:96",
      "a=ssrc:1 cname:x\r\na=ssrc:1 msid:y z\r\na=ssrc:2 a\r\na=ssrc:3 a\r\n"
      "a=ssrc:4 a\r\na=ssrc:5 a\r\na=ssrc:6 a\r\na=ssrc:7 a\r\na=ssrc:8 a\r\n"
      "a=ssrc:9 a\r\na=ssrc:4294967295 a\r\na=rtpmap:96"));
  CHECK(rtcsdpt_o.m[1].ssrc_n == RTCSDP_SSRC_MAX);
  CHECK(rtcsdpt_o.m[1].ssrc[0] == 1 && rtcsdpt_o.m[1].ssrc[7] == 8);
}

/* ---- data channel limits ---- */

/* RFC 8841 6.1, 6.2: 64K without the line, 0 and what 32 bits cannot hold are
 * "no limit", never a small number. */
static void test_rtcsdp_max_message_size(void) {
  static const struct {
    const char* v;
    u32         want;
  } t[] = {
      {"0", 0xffffffffu},
      {"1", 1},
      {"4294967295", 0xffffffffu},
      {"4294967296", 0xffffffffu},
      {"18446744073709551617", 0xffffffffu}};
  rtcsdpt_load(rtcsdpt_base);
  CHECK(rtcsdpt_parse() && rtcsdpt_o.max_msg == 65536);
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    rtcsdpt_load(rtcsdpt_base);
    rtcsdpt_add("a=max-message-size:");
    rtcsdpt_add(t[i].v);
    rtcsdpt_add("\r\n");
    CHECK(rtcsdpt_parse() && rtcsdpt_o.max_msg == t[i].want);
  }
  rtcsdpt_edit("18446744073709551617", "12x");
  CHECK(!rtcsdpt_parse());
}

/* ---- offers taken although something is odd ---- */

static const char* const rtcsdpt_fine[][2] = {
    {"a=setup:actpass", "a=setup:active"},
    {"a=rtcp-mux\r\n", "a=rtcp-mux\r\na=rtcp-mux-only\r\n"},
    /* unknown attribute, other hash beside SHA-256, b= of any type */
    {"a=mid:a\r\n", "a=mid:a\r\na=xyz:\"(@\r\na=key-mgmt:mikey \r\n"},
    {"a=fingerprint:", "a=fingerprint:md5 AA:BB\r\na=fingerprint:"},
    {"c=IN IP4 0.0.0.0\r\n", "c=IN IP6 ::\r\nb=AS:512\r\nb=X-foo:1\r\n"},
    {"c=IN IP4 0.0.0.0\r\n", ""},
    /* SDES keys are not read (CVE-2026-115928) */
    {"a=mid:a\r\n",
     "a=mid:a\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:\r\n"},
    /* candidates are checked and dropped: none, mDNS, an unknown extension */
    {"a=mid:a\r\n",
     "a=mid:a\r\na=candidate:1 1 UDP 2122 f-a.local 9 typ host gen 0\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=rtcp:9 IN IP4 0.0.0.0\r\n"},
    {"a=mid:a\r\n",
     "a=mid:a\r\na=candidate:1 1 UDP 2122 192.0.2.9 9 typ host\r\n"
     "a=end-of-candidates\r\n"},
    {"a=mid:a\r\n",
     "a=mid:a\r\na=remote-candidates:1 192.0.2.1 9 2 192.0.2.1 10\r\n"},
    /* apt may stand anywhere among the parameters (RFC 4588 8.1) */
    {"apt=96", "rtx-time=3000;apt=96"},
    {"apt=96", "rtx-time=3000; apt=96"},
    /* two groups: only the first counts (RFC 9143 5) */
    {"a=group:BUNDLE a v d\r\n",
     "a=group:LS a v\r\na=group:BUNDLE a v d\r\na=group:BUNDLE x\r\n"},
    /* session lines in their order (RFC 8866 5) */
    {"s=-\r\n",
     "s=-\r\ni=x\r\nu=x\r\ne=x\r\np=x\r\np=y\r\nc=IN IP4 h.example"
     "\r\nb=CT:1\r\n"},
    {"t=0 0\r\n", "t=0 0\r\nr=1 2 3\r\n"},
    /* CVE-2016-9937: many blank-separated Opus parameters */
    {"stereo=1", "; ; ; ;  stereo = 1 ; ; x"},
    /* CVE-2026-41416: ptime is not a size here */
    {"a=mid:a\r\n", "a=mid:a\r\na=ptime:4294967295\r\na=maxptime:0\r\n"},
};

static void test_rtcsdp_takes_odd_but_valid_offers(void) {
  for (usz i = 0; i < sizeof rtcsdpt_fine / sizeof *rtcsdpt_fine; i++) {
    int ok = rtcsdpt_with(rtcsdpt_fine[i][0], rtcsdpt_fine[i][1]);
    CHECK(ok && rtcsdpt_o.m[0].ok && rtcsdpt_o.m[1].ok && rtcsdpt_o.m[2].ok);
    CHECK(rtcsdpt_o.fp[31] == 0x1f);
  }
}

/* RFC 8866 5: a bare LF ends a line too, and the last line may have none. */
static void test_rtcsdp_takes_lf_lines(void) {
  usz n = 0;
  rtcsdpt_load(rtcsdpt_base);
  for (usz i = 0; i < rtcsdpt_n; i++) {
    if (rtcsdpt_buf[i] != '\r') {
      rtcsdpt_buf[n++] = rtcsdpt_buf[i];
    }
  }
  rtcsdpt_n = n;
  CHECK(rtcsdpt_parse() && rtcsdpt_o.m[2].ok);
  rtcsdpt_n--;
  CHECK(rtcsdpt_parse() && rtcsdpt_o.sctp_port == 5001);
}

/* ---- offers refused ---- */

static const char* const rtcsdpt_bad[][2] = {
    /* no usable transport: ICE, DTLS, BUNDLE (RFC 9429 5.8.3, RFC 8839 4.3.2;
     * CVE-2026-14935, CVE-2020-13898) */
    {"a=ice-ufrag:abcd\r\n", ""},
    {"a=ice-pwd:0123456789012345678901\r\n", ""},
    {"a=fingerprint:sha-256", "a=fingerprint:sha-1"},
    {"a=setup:actpass\r\n", ""},
    {"a=setup:actpass", "a=setup:passive"},
    {"a=setup:actpass", "a=setup:holdconn"},
    {"a=group:BUNDLE a v d\r\n", ""},
    {"a=group:BUNDLE a v d\r\n", "a=group:BUNDLE\r\n"},
    {"a=group:BUNDLE a v d\r\n", "a=group:BUNDLE x y\r\n"},
    {"a=group:BUNDLE", "a=ice-lite\r\na=group:BUNDLE"},
    /* credentials outside the ABNF (RFC 8839 5.4) */
    {"ufrag:abcd", "ufrag:abc"},
    {"ufrag:abcd", "ufrag:ab-d"},
    {"ufrag:abcd", "ufrag:"},
    {"pwd:0123456789012345678901", "pwd:012345678901234567890"},
    {"pwd:0123456789012345678901", "pwd:01234567890123456789 1"},
    /* fingerprint text */
    {"00:01:02", "0:01:02"},
    {"00:01:02", "00:01:0g"},
    {"00:01:02", "00;01:02"},
    {"00:01:02", "00:01"},
    {"1e:1F", "1e:1F:20"},
    {"a=setup:actpass", "a=setup:both"},
    {"a=setup:actpass", "a=setup:active\r\na=tls-id:short"},
    {"a=setup:actpass", "a=setup:active\r\na=tls-id:ABCDEFGHIJKLMNOPQRS="},
    /* contradictions (RFC 9429 5.8.3, RFC 8841 5.1, RFC 5888 9.1) */
    {"a=rtcp-mux\r\n", "a=rtcp-mux-only\r\n"},
    {"a=sctp-port:5001\r\n", ""},
    {"a=mid:v", "a=mid:a"},
    /* text the answer would repeat (RFC 8866 9) */
    {"webrtc-datachannel", "webrtc\x01"},
    {"webrtc-datachannel", "webrtc-datachannel \x80"},
    {"m=video", "m=vid\xffo"},
    {"UDP/DTLS/SCTP", "UDP/DTLS\x7f/SCTP"},
    {"a=mid:d", "a=mid:\t"},
    /* numbers (RFC 8866 9) */
    {"sctp-port:5001", "sctp-port:65536"},
    {"sctp-port:5001", "sctp-port:005001"},
    {"sctp-port:5001", "sctp-port:-1"},
    {"m=audio 9 ", "m=audio 65536 "},
    {"m=audio 9 ", "m=audio 9/ "},
    {"m=audio 9 ", "m=audio  "},
    {"SAVPF 0 111", "SAVPF 128 111"},
    {"SAVPF 0 111", "SAVPF 18446744073709551727 111"}, /* 2^64 + 111 */
    {"SAVPF 0 111", "SAVPF  111"},
    {"UDP/TLS/RTP/SAVPF 0 111 112", "UDP/TLS/RTP/SAVPF"},
    {"rtpmap:111", "rtpmap:128"}, /* CVE-2026-57159 */
    {"rtpmap:111", "rtpmap:4294967407"},
    {"rtpmap:111", "rtpmap:113"}, /* not in m= */
    {"rtpmap:111 opus/48000/2", "rtpmap:111 opus"},
    {"rtpmap:111 opus/48000/2", "rtpmap:111 opus/"},
    {"rtpmap:111 opus/48000/2", "rtpmap:111 opus/99999999999"},
    {"rtpmap:111 opus/48000/2", "rtpmap:111"},
    {"fmtp:111 stereo=1", "fmtp:111"},
    {"fmtp:111 stereo=1", "fmtp:5 stereo=1"},
    {"apt=96", "apt=95"}, /* RFC 9429 5.10 */
    {"apt=96", "apt=x"},
    {"apt=96", "rtx-time=3000;apt=95"},
    {"apt=96", "rtx-time=3000; apt=95"},
    {"a=mid:a\r\n", "a=mid:a\r\na=rtcp:\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=rtcp:65536\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=rtcp:x IN IP4 0.0.0.0\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=rtcp:9  IN IP4 0.0.0.0\r\n"},
    /* RFC 8839 5.2 */
    {"a=mid:a\r\n", "a=mid:a\r\na=remote-candidates:\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=remote-candidates:1 h\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=remote-candidates:1 h 9 2\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=remote-candidates:x h 9\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=remote-candidates:1 h 65536\r\n"},
    {"rtcp-fb:96 nack", "rtcp-fb:128 nack"},
    {"rtcp-fb:96 nack", "rtcp-fb:96"},
    {"extmap:4 ", "extmap:0 "},
    {"extmap:4 ", "extmap:x "},
    {"extmap:4 " RTCSDPT_MID_URI, "extmap:4"},
    {"a=mid:a\r\n", "a=mid:a\r\na=ssrc:4294967296 cname:x\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=ssrc:1\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=msid:x y z\r\n"},
    {"a=mid:a\r\n", "a=mid:a b\r\n"},
    {"a=mid:a\r\n", "a=mid:\r\n"},
    {"a=rtcp-mux\r\n", "a=rtcp-mux:1\r\n"},
    /* candidates (RFC 8839 5.1; CVE-2023-40018) */
    {"a=mid:a\r\n", "a=mid:a\r\na=candidate:1 1 udp 1 1.2.3.4 9 typ\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=candidate:1 999 udp 1 h 9 typ host\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=candidate:1 1 udp 1 h 65536 typ host\r\n"},
    {"a=mid:a\r\n", "a=mid:a\r\na=candidate:1 1 udp 1 h 9 type host\r\n"},
    /* session lines: value, order, presence (RFC 8866 5) */
    {"v=0", "v=1"},
    {"v=0\r\n", ""},
    {"s=-\r\n", ""},
    {"s=-\r\n", "s=\r\n"},
    {"t=0 0\r\n", ""},
    {"t=0 0", "t=0"},
    {"t=0 0", "t=0 x"},
    {"t=0 0\r\n", "t=0 0\r\nz=\r\n"},
    {"t=0 0\r\n", "t=0 0\r\nk=\r\n"},
    {"t=0 0\r\n", "t=0 0\r\nk=x\r\nz=1 2\r\n"}, /* z= comes first */
    {"o=- 42 7 IN IP4 127.0.0.1\r\ns=-\r\n",
     "s=-\r\no=- 42 7 IN IP4 127.0.0.1\r\n"},
    {"o=- 42 7 IN", "o=- 42 IN"},
    {"o=- 42 7 IN", "o=- x 7 IN"},
    {"o=- 42 7 IN", "o=- 18446744073709551616 7 IN"},
    {"s=-\r\n", "s=-\r\ns=-\r\n"},
    {"c=IN IP4 0.0.0.0", "c=IN IP4"},
    {"c=IN IP4 0.0.0.0\r\n", "b=AS\r\n"},
    {"c=IN IP4 0.0.0.0\r\na=mid:a\r\n", "a=mid:a\r\nc=IN IP4 0.0.0.0\r\n"},
    {"t=0 0\r\n", "t=0 0\r\nx=1\r\n"},
    {"c=IN IP4 0.0.0.0\r\na=mid:a", "t=0 0\r\na=mid:a"}, /* not in a section */
    /* lines of 0, 1 and 2 bytes, a CR inside (CVE-2022-31001 to 31003) */
    {"s=-\r\n", "s=-\r\n\r\n"},
    {"s=-\r\n", "s=-\r\nt\r\n"},
    {"s=-\r\n", "s=-\r\ni \r\n"},
    {"s=-\r\n", "s=-\rx\r\n"},
    {"a=rtcp-mux\r\n", "a=\r\n"},
    {"a=rtcp-mux\r\n", "a=(x)\r\n"},
};

static void test_rtcsdp_refuses_bad_offers(void) {
  for (usz i = 0; i < sizeof rtcsdpt_bad / sizeof *rtcsdpt_bad; i++) {
    int took = rtcsdpt_with(rtcsdpt_bad[i][0], rtcsdpt_bad[i][1]);
    CHECK(!took);
    if (took) {
      printf("  taken: %s\n", rtcsdpt_bad[i][1]);
    }
  }
}

/* A second RTP section needs its own a=rtcp-mux or the tagged one's; with
 * none anywhere only data could be left, and its transport is the audio's. */
static void test_rtcsdp_needs_rtcp_mux(void) {
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("a=mid:v\r\na=rtcp-mux\r\n", "a=mid:v\r\n");
  CHECK(rtcsdpt_parse() && rtcsdpt_o.m[1].ok); /* the tagged one's */
  rtcsdpt_edit("a=rtcp-mux\r\n", "");
  CHECK(!rtcsdpt_parse());
}

static void test_rtcsdp_refuses_nul_and_empty(void) {
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_buf[10] = 0;
  CHECK(!rtcsdpt_parse());
  rtcsdpt_n = 0;
  CHECK(!rtcsdpt_parse());
  rtcsdpt_load("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n");
  CHECK(!rtcsdpt_parse()); /* no section at all */
}

/* RFC 8839 5.4: at most 256 characters each (CVE-2019-11760). */
static void test_rtcsdp_credential_length(void) {
  static const char* const heads[] = {"a=ice-ufrag:", "a=ice-pwd:"};
  char                     longer[300];
  for (usz i = 0; i < 2; i++) {
    usz n = wired_cstr_len(heads[i]);
    usz have;
    rtcsdpt_load(rtcsdpt_base);
    CHECK(rtcsdpt_parse());
    have = i ? rtcsdpt_o.pwd.n : rtcsdpt_o.ufrag.n;
    bytes_memset(longer, 'x', sizeof longer);
    bytes_memcpy(longer, heads[i], n);
    longer[n + 256 - have] = 0;
    rtcsdpt_edit(heads[i], longer);
    CHECK(rtcsdpt_parse());
    rtcsdpt_edit(heads[i], i ? "a=ice-pwd:x" : "a=ice-ufrag:x");
    CHECK(!rtcsdpt_parse());
  }
}

/* A huge line is refused by the cap, not by a 16-bit length that wrapped
 * (GHSA-fc3v-cp6h-jfw5, CVE-2020-13899). */
static void test_rtcsdp_length_cap(void) {
  usz pad;
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_add("a=x:");
  pad = RTCSDP_OFFER_MAX - 2 - rtcsdpt_n;
  bytes_memset(rtcsdpt_buf + rtcsdpt_n, 'y', pad + 1);
  rtcsdpt_n += pad;
  rtcsdpt_add("\r\n");
  CHECK(rtcsdpt_n == RTCSDP_OFFER_MAX && rtcsdpt_parse());
  rtcsdpt_edit("a=x:", "a=x:y");
  CHECK(!rtcsdpt_parse());
}

/* Every a=rtpmap and a=fmtp line looks its payload type up in the list of
 * formats, so the list has a cap: 128 payload types of three digits. */
static void test_rtcsdp_format_list_is_capped(void) {
  static char m[RTCSDP_FMTS_MAX + 8];
  const char  from[] = "0 111 112";
  const usz   n      = sizeof from - 1;
  bytes_memcpy(m, from, n);
  for (usz i = n; i < RTCSDP_FMTS_MAX; i++) {
    m[i] = (i - n) % 2 ? '9' : ' ';
  }
  m[RTCSDP_FMTS_MAX - 1] = '9';
  CHECK(rtcsdpt_with(from, m) && rtcsdpt_o.m[0].ok);
  CHECK(rtcsdpt_o.m[0].pt == 111);
  m[RTCSDP_FMTS_MAX] = '9';
  CHECK(!rtcsdpt_with(from, m));
  bytes_memset(m, '0', sizeof m - 1); /* one long way to write 111 */
  bytes_memcpy(m + sizeof m - 1 - 7, "111 112", 7);
  CHECK(!rtcsdpt_with("111 112", m));
}

/* Every prefix and every single-byte change of a real offer ends in an
 * answer or a refusal (the sanitizer build watches the bounds), and an
 * accepted one can always be answered. */
static void test_rtcsdp_survives_truncation_and_damage(void) {
  rtcsdp_local l  = rtcsdpt_local();
  int          ok = 1;
  rtcsdpt_load(rtcsdpt_chrome);
  for (usz n = rtcsdpt_n; n > 0; n--) {
    rtcsdpt_n = n;
    ok &= !rtcsdpt_parse() || rtcsdpt_answer(&l);
  }
  rtcsdpt_load(rtcsdpt_base);
  for (usz i = 0; i < rtcsdpt_n; i++) {
    char was       = rtcsdpt_buf[i];
    rtcsdpt_buf[i] = (char)(was ^ 0x11);
    ok &= !rtcsdpt_parse() || rtcsdpt_answer(&l);
    rtcsdpt_buf[i] = was;
  }
  CHECK(ok);
}

/* ---- the writer ---- */

/* RFC 8842 5.3: ours exactly when the offer had one. */
static void test_rtcsdp_tls_id_only_if_offered(void) {
  rtcsdp_local l = rtcsdpt_local();
  rtcsdpt_load(rtcsdpt_base);
  CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l));
  CHECK(!rtcsdpt_has("tls-id"));
  CHECK(rtcsdpt_with(
      "a=setup:actpass\r\n",
      "a=setup:actpass\r\na=tls-id:ABCDEFGHIJKLMNOPQRST\r\n"));
  CHECK(wired_span_eq_cstr(rtcsdpt_o.tls_id, "ABCDEFGHIJKLMNOPQRST"));
  CHECK(rtcsdpt_answer(&l));
  CHECK(rtcsdpt_count("a=tls-id:abcdefghijklmnopqrstuvwx\r\n") == 1);
  l.tls_id = wired_span_cstr("-_+/abcdefghijklmn.0");
  CHECK(!rtcsdpt_answer(&l));
  l.tls_id = wired_span_cstr("-_+/abcdefghijklmn00");
  CHECK(rtcsdpt_answer(&l));
  l.tls_id = wired_span_of(0, 0);
  CHECK(!rtcsdpt_answer(&l));
}

/* RFC 9429 5.1.2, RFC 3264 6: any DTLS-SRTP profile name, t= and the format
 * come back unchanged. */
static void test_rtcsdp_repeats_profile_and_timing(void) {
  rtcsdp_local l = rtcsdpt_local();
  rtcsdpt_load(rtcsdpt_base);
  rtcsdpt_edit("UDP/TLS/RTP/SAVPF", "RTP/SAVPF");
  rtcsdpt_edit("UDP/TLS/RTP/SAVPF", "RTP/SAVPF");
  rtcsdpt_edit("UDP/DTLS/SCTP", "DTLS/SCTP");
  rtcsdpt_edit("t=0 0", "t=3 04");
  CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l));
  CHECK(rtcsdpt_has("\r\nt=3 04\r\n"));
  CHECK(rtcsdpt_has("m=audio 4433 RTP/SAVPF 111\r\n"));
  CHECK(rtcsdpt_has("m=application 4433 DTLS/SCTP webrtc-datachannel\r\n"));
}

/* An IPv6 default candidate, every digit count of a group. */
static void test_rtcsdp_writes_ipv6_candidate(void) {
  rtcsdp_local l = rtcsdpt_local();
  l.cand_n       = 1;
  l.cand[0]      = (rtcaddr){
      {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x1a, [14] = 0xff, 0xff}, 65535, 1};
  rtcsdpt_load(rtcsdpt_base);
  CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l));
  CHECK(rtcsdpt_has("c=IN IP6 2001:DB8:0:1A:0:0:0:FFFF\r\n"));
  CHECK(rtcsdpt_has(
      "a=candidate:1 1 udp 2130706431 2001:DB8:0:1A:0:0:0:FFFF 65535 typ "
      "host\r\na=end"));
}

/* No room: nothing is left behind, at any size (CVE-2022-39244). */
static void test_rtcsdp_answer_fits_or_is_undone(void) {
  rtcsdp_local l = rtcsdpt_local();
  usz          full;
  rtcsdpt_load(rtcsdpt_base);
  CHECK(rtcsdpt_parse() && rtcsdpt_answer(&l));
  full = rtcsdpt_ans.len;
  for (usz cap = 0; cap <= full; cap++) {
    u8         b[2048];
    wired_obuf o = {b, cap, cap ? 1 : 0};
    CHECK(rtcsdp_write_answer(&rtcsdpt_o, &l, &o) == 0);
    CHECK(o.len == (cap ? 1 : 0));
  }
  rtcsdpt_ans = obuf_of(rtcsdpt_out, full);
  CHECK(rtcsdp_write_answer(&rtcsdpt_o, &l, &rtcsdpt_ans) == 1);
}

/* Strings of the caller's cannot add a line, and the answer needs a
 * candidate and an identity. */
static void test_rtcsdp_refuses_an_unusable_local_side(void) {
  rtcsdp_local good = rtcsdpt_local(), l = good;
  rtcsdpt_load(rtcsdpt_base);
  CHECK(rtcsdpt_parse());
  l.cname = wired_span_cstr("x\r\na=y");
  CHECK(!rtcsdpt_answer(&l));
  l         = good;
  l.msid[1] = wired_span_cstr("s\nt");
  CHECK(!rtcsdpt_answer(&l));
  l.msid[1] = wired_span_cstr("a b c");
  CHECK(!rtcsdpt_answer(&l));
  l       = good;
  l.ufrag = wired_span_of(0, 0);
  CHECK(!rtcsdpt_answer(&l));
  l        = good;
  l.cand_n = 0;
  CHECK(!rtcsdpt_answer(&l));
  l.cand_n = 3;
  CHECK(!rtcsdpt_answer(&l));
  CHECK(rtcsdpt_answer(&good));
}

void test_rtcsdp(void) {
  test_rtcsdp_reads_chrome();
  test_rtcsdp_reads_firefox();
  test_rtcsdp_answer_chrome_took();
  test_rtcsdp_direction_is_the_mirror_cut_to_our_wish();
  test_rtcsdp_takes_as_many_sections_as_it_says();
  test_rtcsdp_rejects_one_section();
  test_rtcsdp_rejected_section_is_written_bare();
  test_rtcsdp_tags_the_first_usable_section();
  test_rtcsdp_tag_follows_the_group_order();
  test_rtcsdp_tagged_section_wins_a_clash();
  test_rtcsdp_mid_length();
  test_rtcsdp_second_data_section_is_rejected();
  test_rtcsdp_picks_the_preferred_payload_type();
  test_rtcsdp_passes_over_rtcp_payload_types();
  test_rtcsdp_repeats_mux_only();
  test_rtcsdp_drops_zone_and_key_lines();
  test_rtcsdp_feedback_is_an_intersection();
  test_rtcsdp_mid_extension_id();
  test_rtcsdp_ssrcs_are_distinct_and_bounded();
  test_rtcsdp_max_message_size();
  test_rtcsdp_takes_odd_but_valid_offers();
  test_rtcsdp_takes_lf_lines();
  test_rtcsdp_refuses_bad_offers();
  test_rtcsdp_needs_rtcp_mux();
  test_rtcsdp_refuses_nul_and_empty();
  test_rtcsdp_credential_length();
  test_rtcsdp_length_cap();
  test_rtcsdp_format_list_is_capped();
  test_rtcsdp_survives_truncation_and_damage();
  test_rtcsdp_tls_id_only_if_offered();
  test_rtcsdp_repeats_profile_and_timing();
  test_rtcsdp_writes_ipv6_candidate();
  test_rtcsdp_answer_fits_or_is_undone();
  test_rtcsdp_refuses_an_unusable_local_side();
}
