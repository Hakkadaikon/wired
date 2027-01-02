#ifndef RTCSDP_FIXTURE_H
#define RTCSDP_FIXTURE_H

#include "app/webrtc/sdp/rtcsdp.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* A small hand-written offer, edited one line at a time, and what the answer
 * to it says. */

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

#endif
