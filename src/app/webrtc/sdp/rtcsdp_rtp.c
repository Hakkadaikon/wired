#include "app/webrtc/sdp/rtcsdp_impl.h"
#include "common/bytes/util/lines.h"

/* The attributes of RTP sections (RFC 8866 6.6 and 6.15, RFC 4585 4.2, RFC
 * 8285 5, RFC 5576 4.1). */

/* The one codec per kind, as a=rtpmap names it (RFC 7587 7, RFC 7741 6.2.1);
 * names compare without case (RFC 8866 5.14). */
static const char* const rtcsdp_codecs[] = {
    "", "opus/48000/2", "VP8/90000", ""};

/* "name/clock" or "name/clock/channels". */
static int rtcsdp_encoding_ok(wired_span e) {
  u64        clock;
  wired_span rest = rtcsdp_after(e, '/');
  return rtcsdp_token(rtcsdp_before(e, '/')) &&
         rtcsdp_num(rtcsdp_before(rest, '/'), 0xffffffffu, &clock);
}

static int rtcsdp_is_codec(const rtcsdp_media* m, wired_span e) {
  return ascii_dns_eq(e, wired_span_cstr(rtcsdp_codecs[m->kind]));
}

/* Of several formats with the codec, the browser's first wins (RFC 8866
 * 5.14). */
static void rtcsdp_pick_pt(rtcsdp_parse* p, u64 pt, int at) {
  rtcsdp_lvl* l = rtcsdp_cur_lvl(p);
  if (at < l->pt_at) {
    l->pt_at                = (u8)at;
    rtcsdp_cur_media(p)->pt = (u8)pt;
  }
}

static int rtcsdp_read_rtpmap(wired_span v, u64* pt, wired_span* e) {
  return rtcsdp_lead_num(v, 127, pt, e) && rtcsdp_encoding_ok(*e);
}

int rtcsdp_take_rtpmap(rtcsdp_parse* p, wired_span v) {
  rtcsdp_media* m = rtcsdp_cur_media(p);
  wired_span    e;
  u64           pt;
  int           at;
  if (!rtcsdp_read_rtpmap(v, &pt, &e)) {
    return 0;
  }
  at = rtcsdp_fmt_at(m->fmts, pt);
  if (rtcsdp_is_codec(m, e)) {
    rtcsdp_pick_pt(p, pt, at & 0xff);
  }
  return at >= 0;
}

/* RTX: the format it repairs must be one of the section's (RFC 4588 8.1). */
static int rtcsdp_apt_ok(wired_span fmts, wired_span params) {
  static const char apt[] = "apt=";
  u64               pt;
  wired_span        head = bytes_sub(params, 0, (usz)u64_min(params.n, 4));
  if (!wired_span_eq_cstr(head, apt)) {
    return 1;
  }
  return rtcsdp_num(
             rtcsdp_before(bytes_sub(params, 4, params.n), ';'), 127, &pt) &&
         rtcsdp_fmt_at(fmts, pt) >= 0;
}

static int rtcsdp_fmtp_ok(wired_span fmts, wired_span v) {
  wired_span params;
  u64        pt;
  return rtcsdp_lead_num(v, 127, &pt, &params) &&
         rtcsdp_fmt_at(fmts, pt) >= 0 && rtcsdp_apt_ok(fmts, params);
}

int rtcsdp_take_fmtp(rtcsdp_parse* p, wired_span v) {
  const rtcsdp_media* m = rtcsdp_cur_media(p);
  return rtcsdp_is_rtp(m) ? rtcsdp_fmtp_ok(m->fmts, v) : v.n != 0;
}

static int rtcsdp_any_pt(wired_span w) { return wired_span_eq_cstr(w, "*"); }

int rtcsdp_take_fb(rtcsdp_parse* p, wired_span v) {
  wired_span w = rtcsdp_before(v, ' ');
  u64        pt;
  (void)p;
  return rtcsdp_after(v, ' ').n &&
         (rtcsdp_any_pt(w) || rtcsdp_num(w, 127, &pt));
}

/* The MID extension, in the one direction-less form and with an ID the
 * one-byte header can carry (RFC 8285 4.2, 7). */
static int rtcsdp_ext_usable(wired_span id, u64 n, wired_span uri) {
  return bytes_find(id, 0, '/') == id.n && n <= 14 &&
         wired_span_eq_cstr(rtcsdp_before(uri, ' '), RTCSDP_MID_URI);
}

static int rtcsdp_ext_id(wired_span id, u64* n) {
  return rtcsdp_num(rtcsdp_before(id, '/'), 65535, n) && *n;
}

int rtcsdp_take_extmap(rtcsdp_parse* p, wired_span v) {
  wired_span id  = rtcsdp_before(v, ' ');
  wired_span uri = rtcsdp_after(v, ' ');
  u64        n   = 0;
  int        ok  = rtcsdp_ext_id(id, &n);
  if (rtcsdp_ext_usable(id, n, uri)) {
    rtcsdp_cur_media(p)->mid_ext = (u8)n;
  }
  return ok && uri.n;
}

static int rtcsdp_ssrc_new(const rtcsdp_media* m, u32 ssrc) {
  return m->ssrc_n < RTCSDP_SSRC_MAX && !u32_in(ssrc, m->ssrc, m->ssrc_n);
}

int rtcsdp_take_ssrc(rtcsdp_parse* p, wired_span v) {
  rtcsdp_media* m = rtcsdp_cur_media(p);
  wired_span    attr;
  u64           ssrc;
  if (!rtcsdp_lead_num(v, 0xffffffffu, &ssrc, &attr)) {
    return 0;
  }
  if (rtcsdp_ssrc_new(m, (u32)ssrc)) {
    m->ssrc[m->ssrc_n++] = (u32)ssrc;
  }
  return 1;
}

const char* rtcsdp_fb_text(usz i) {
  static const char* const text[] = {
      "nack", "nack pli", "ccm fir", "ack ccfb", 0};
  return text[i];
}

/* 0 for a type that is not ours: the bit of the list's end. */
static u8 rtcsdp_fb_bit(wired_span type) {
  usz i = 0;
  while (rtcsdp_fb_text(i) && !wired_span_eq_cstr(type, rtcsdp_fb_text(i))) {
    i++;
  }
  return (u8)(1u << i) & RTCSDP_FB_ALL;
}

/* w names m's payload type, or every one. */
static int rtcsdp_for_pt(const rtcsdp_media* m, wired_span w) {
  u64 pt = 128;
  return rtcsdp_any_pt(w) || (rtcsdp_num(w, 127, &pt) && pt == m->pt);
}

static void rtcsdp_rescan_line(rtcsdp_media* m, wired_span l) {
  wired_span v    = rtcsdp_after(l, ':');
  wired_span rest = rtcsdp_after(v, ' ');
  wired_span name = rtcsdp_before(l, ':');
  int        ours = rtcsdp_for_pt(m, rtcsdp_before(v, ' '));
  if (ours & wired_span_eq_cstr(name, "a=rtcp-fb")) {
    m->fb |= rtcsdp_fb_bit(rest);
  }
  if (ours & wired_span_eq_cstr(name, "a=fmtp")) {
    m->fmtp = rest;
  }
}

void rtcsdp_rescan(rtcsdp_media* m, wired_span body) {
  usz off = 0;
  while (off < body.n) {
    rtcsdp_rescan_line(m, rtcsdp_line(body, &off));
  }
}
