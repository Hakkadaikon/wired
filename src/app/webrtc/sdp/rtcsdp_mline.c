#include "app/webrtc/sdp/rtcsdp_impl.h"

/* m= (RFC 8866 5.14), and the sections this side can take (RFC 9429 5.1.2,
 * RFC 8841 4.3). */

static const char* const rtcsdp_rtp_protos[] = {
    "UDP/TLS/RTP/SAVPF",  "UDP/TLS/RTP/SAVP",  "RTP/SAVPF",
    "RTP/SAVP",           "RTP/AVPF",          "RTP/AVP",
    "TCP/DTLS/RTP/SAVPF", "TCP/DTLS/RTP/SAVP", 0};
static const char* const rtcsdp_data_protos[] = {
    "UDP/DTLS/SCTP", "TCP/DTLS/SCTP", "DTLS/SCTP", 0};

static const char* const rtcsdp_no_protos[] = {0};

static const struct {
  const char*        media;
  const char* const* protos;
} rtcsdp_kinds[] = {
    {"", rtcsdp_no_protos},
    {"audio", rtcsdp_rtp_protos},
    {"video", rtcsdp_rtp_protos},
    {"application", rtcsdp_data_protos},
};
#define RTCSDP_KINDS (sizeof rtcsdp_kinds / sizeof *rtcsdp_kinds)

static int rtcsdp_proto_in(wired_span proto, const char* const* list) {
  while (*list && !wired_span_eq_cstr(proto, *list)) {
    list++;
  }
  return *list != 0;
}

static u8 rtcsdp_kind_named(wired_span media) {
  u8 i = RTCSDP_KINDS - 1;
  while (i && !wired_span_eq_cstr(media, rtcsdp_kinds[i].media)) {
    i--;
  }
  return i;
}

static u8 rtcsdp_kind_of(const rtcsdp_media* m) {
  u8 kind = rtcsdp_kind_named(m->media);
  return rtcsdp_proto_in(m->proto, rtcsdp_kinds[kind].protos) ? kind
                                                              : RTCSDP_OTHER;
}

/* Every format of an RTP section is a payload type 0-127. */
static int rtcsdp_pts_ok(wired_span fmts) {
  usz off = 0;
  u64 pt;
  while (off < fmts.n) {
    if (!rtcsdp_num(rtcsdp_word(fmts, &off), 127, &pt)) {
      return 0;
    }
  }
  return 1;
}

/* Every line about a payload type searches the list, hence the cap. It also
 * keeps positions in the list below 256 (rtcsdp_lvl.pt_at). */
static int rtcsdp_pt_list_ok(wired_span fmts) {
  return fmts.n <= RTCSDP_FMTS_MAX && rtcsdp_pts_ok(fmts);
}

static int rtcsdp_fmts_ok(const rtcsdp_media* m) {
  return rtcsdp_is_rtp(m) ? rtcsdp_pt_list_ok(m->fmts)
                          : rtcsdp_visible_words(m->fmts) != 0;
}

/* "9" or "9/2"; the number of ports is read and not used. */
static int rtcsdp_port(wired_span w, u16* out) {
  u64 port = 0, count;
  int ok   = rtcsdp_num(rtcsdp_before(w, '/'), 65535, &port);
  *out     = (u16)port;
  if (bytes_find(w, 0, '/') < w.n) {
    ok &= rtcsdp_num(rtcsdp_after(w, '/'), 65535, &count);
  }
  return ok;
}

static int rtcsdp_m_words(rtcsdp_media* m, u16* port, wired_span v) {
  usz        off = 0;
  wired_span w;
  m->media = rtcsdp_word(v, &off);
  w        = rtcsdp_word(v, &off);
  m->proto = rtcsdp_word(v, &off);
  m->fmts  = bytes_sub(v, u64_min(off, v.n), v.n);
  return rtcsdp_token(m->media) && rtcsdp_port(w, port) &&
         rtcsdp_visible_words(v) > 3;
}

int rtcsdp_take_m(rtcsdp_parse* p, wired_span v) {
  rtcsdp_media* m;
  rtcsdp_lvl*   l;
  if (p->cur == RTCSDP_MEDIA_MAX) {
    return 0;
  }
  p->cur++;
  p->rank = 0;
  p->o->n = p->cur;
  m       = rtcsdp_cur_media(p);
  l       = rtcsdp_cur_lvl(p);
  *m      = p->def; /* session values, until the section has its own */
  *l      = (rtcsdp_lvl){.body = v, .pt_at = 255, .max_msg = 65536};
  if (!rtcsdp_m_words(m, &l->port, v)) {
    return 0;
  }
  m->kind = rtcsdp_kind_of(m);
  return rtcsdp_fmts_ok(m);
}
