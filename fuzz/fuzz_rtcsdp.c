/* libFuzzer harness for the SDP answerer (RFC 8866 9, RFC 3264 6, RFC 9429
 * 5.3.1): the input is an offer. An offer that is taken must hold at most
 * RTCSDP_MEDIA_MAX sections with a usable tagged one and views inside the
 * input, and its answer must fit RTCSDP_ANSWER_MAX, have one m= line per
 * offered section and only whole, printable lines; else abort. Hosted build
 * only -- mirrors tests/run.c's unity-include style, but this file itself may
 * use the standard library since it lives outside src/. Seeds:
 * fuzz/corpus/fuzz_rtcsdp/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/webrtc/sdp/rtcsdp_answer.c"
#include "app/webrtc/sdp/rtcsdp_attr.c"
#include "app/webrtc/sdp/rtcsdp_bw.c"
#include "app/webrtc/sdp/rtcsdp_ext.c"
#include "app/webrtc/sdp/rtcsdp_lex.c"
#include "app/webrtc/sdp/rtcsdp_lines.c"
#include "app/webrtc/sdp/rtcsdp_ls.c"
#include "app/webrtc/sdp/rtcsdp_mline.c"
#include "app/webrtc/sdp/rtcsdp_offer.c"
#include "app/webrtc/sdp/rtcsdp_param.c"
#include "app/webrtc/sdp/rtcsdp_put.c"
#include "app/webrtc/sdp/rtcsdp_rtp.c"
#include "app/webrtc/sdp/rtcsdp_section.c"
#include "app/webrtc/sdp/rtcsdp_settle.c"
#include "app/webrtc/sdp/rtcsdp_transport.c"
#include "common/bytes/text/text.c"
#include "common/platform/debug/debug.c"

static void fz_need(int ok) {
  if (!ok) {
    abort();
  }
}

static void fz_inside(wired_span v, const u8* p, size_t n) {
  fz_need(!v.n || (v.p >= p && v.n <= n && (size_t)(v.p - p) <= n - v.n));
}

static void fz_media(const rtcsdp_media* m, const u8* p, size_t n) {
  fz_inside(m->media, p, n);
  fz_inside(m->proto, p, n);
  fz_inside(m->fmts, p, n);
  fz_inside(m->mid, p, n);
  fz_inside(m->msid, p, n);
  fz_inside(m->fmtp, p, n);
  fz_need(m->ssrc_n <= RTCSDP_SSRC_MAX && m->pt < 128 && m->mid_ext < 15);
  fz_need(!m->ok || (m->mid.n && m->mid.n <= RTCSDP_MID_MAX));
}

static void fz_offer(const rtcsdp_offer* o, const u8* p, size_t n) {
  fz_need(o->n && o->n <= RTCSDP_MEDIA_MAX && o->tag < o->n);
  fz_need(o->m[o->tag].ok && o->ufrag.n >= 4 && o->pwd.n >= 22);
  for (usz i = 0; i < o->n; i++) {
    fz_media(&o->m[i], p, n);
  }
}

/* Whole lines "x=...", each printable, and as many m= as were offered. */
static void fz_answer(const u8* a, usz n, usz sections) {
  usz at = 0;
  while (at < n) {
    const u8* lf = memchr(a + at, '\n', n - at);
    usz       e  = lf ? (usz)(lf - a) : n;
    fz_need(lf && e >= at + 4 && a[e - 1] == '\r' && a[at + 1] == '=');
    for (usz i = at; i < e - 1; i++) {
      fz_need(a[i] >= 0x20 && a[i] != 0x7f);
    }
    sections -= a[at] == 'm';
    at = e + 1;
  }
  fz_need(n && !sections);
}

static rtcsdp_local fz_local(void) {
  rtcsdp_local l = {
      .ufrag     = wired_span_cstr("uuuuuuuu"),
      .pwd       = wired_span_cstr("pppppppppppppppppppppppp"),
      .cname     = wired_span_cstr("c"),
      .tls_id    = wired_span_cstr("abcdefghijklmnopqrstuvwx"),
      .cand_n    = 2,
      .cand      = {{{255, 255, 255, 255}, 65535, 0}, {{0}, 65535, 1}},
      .fb        = 63, /* as rtcpeer_answer.c: every kind */
      .sctp_port = 5000,
      .max_msg   = 65536};
  memset(l.cand[1].addr, 0xff, 16);
  for (usz i = 0; i < RTCSDP_MEDIA_MAX; i++) {
    l.ssrc[i]     = 0xffffffffu - (u32)i;
    l.recv[i]     = 1;
    l.recv_bps[i] = 0xffffffffu - (u32)i;
  }
  return l;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static rtcsdp_offer o;
  static u8           out[RTCSDP_ANSWER_MAX];
  rtcsdp_local        l = fz_local();
  wired_obuf          a = obuf_of(out, sizeof out);
  u8*                 p = malloc(size ? size : 1);
  if (!p) {
    return 0;
  }
  memcpy(p, data, size);
  if (rtcsdp_parse_offer(wired_span_of(p, size), &o)) {
    fz_offer(&o, p, size);
    /* only an offer with very long texts may be too large to answer */
    if (rtcsdp_write_answer(&o, &l, &a)) {
      fz_answer(out, a.len, o.n);
    } else {
      fz_need(a.len == 0 && size > 2048);
    }
  }
  free(p);
  return 0;
}
