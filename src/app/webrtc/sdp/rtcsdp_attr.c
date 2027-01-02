#include "app/webrtc/sdp/rtcsdp_impl.h"

/* a= (RFC 8866 5.13): a table of the attributes that are read. Any other is
 * ignored, once its name is a token. */

static int rtcsdp_first_bundle(const rtcsdp_parse* p, wired_span semantics) {
  return !p->has_group && wired_span_eq_cstr(semantics, "BUNDLE");
}

static int rtcsdp_take_group(rtcsdp_parse* p, wired_span v) {
  wired_span semantics = rtcsdp_before(v, ' ');
  wired_span mids      = rtcsdp_after(v, ' ');
  if (rtcsdp_first_bundle(p, semantics)) {
    p->has_group = 1;
    p->group     = mids;
  }
  return rtcsdp_token(semantics) && rtcsdp_words(mids) + !mids.n;
}

/* Both sides lite: nobody would send a check (RFC 8839 4.3.2). */
static int rtcsdp_take_ice_lite(rtcsdp_parse* p, wired_span v) {
  (void)p;
  (void)v;
  return 0;
}

static int rtcsdp_take_ice_options(rtcsdp_parse* p, wired_span v) {
  (void)p;
  return rtcsdp_words(v) != 0;
}

static int rtcsdp_take_mid(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_media(p)->mid = v;
  return rtcsdp_token(v);
}

static int rtcsdp_take_dir(rtcsdp_parse* p, wired_span v, u8 dir) {
  rtcsdp_cur_media(p)->dir = dir;
  return v.n == 0;
}

static int rtcsdp_take_sendrecv(rtcsdp_parse* p, wired_span v) {
  return rtcsdp_take_dir(p, v, RTCSDP_SENDRECV);
}

static int rtcsdp_take_sendonly(rtcsdp_parse* p, wired_span v) {
  return rtcsdp_take_dir(p, v, RTCSDP_SEND);
}

static int rtcsdp_take_recvonly(rtcsdp_parse* p, wired_span v) {
  return rtcsdp_take_dir(p, v, RTCSDP_RECV);
}

static int rtcsdp_take_inactive(rtcsdp_parse* p, wired_span v) {
  return rtcsdp_take_dir(p, v, 0);
}

static int rtcsdp_take_mux(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_lvl(p)->mux = 1;
  return v.n == 0;
}

static int rtcsdp_take_mux_only(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_lvl(p)->mux_only = 1;
  return v.n == 0;
}

static int rtcsdp_take_rsize(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_lvl(p)->rsize = 1;
  return v.n == 0;
}

static int rtcsdp_take_bundle_only(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_lvl(p)->bundle_only = 1;
  return v.n == 0;
}

/* One or two words (RFC 9429 5.2.1). */
static int rtcsdp_take_msid(rtcsdp_parse* p, wired_span v) {
  usz n                     = rtcsdp_words(v);
  rtcsdp_cur_media(p)->msid = v;
  return n == 1 || n == 2;
}

/* 1*5DIGIT (RFC 8841 5.2). */
static int rtcsdp_take_sctp_port(rtcsdp_parse* p, wired_span v) {
  u64         port = 0;
  rtcsdp_lvl* l    = rtcsdp_cur_lvl(p);
  int         ok   = v.n <= 5 && rtcsdp_num(v, 65535, &port);
  l->has_sctp      = 1;
  l->sctp_port     = (u16)port;
  return ok;
}

/* Any number of digits; 0 and what 32 bits cannot hold both mean "more than
 * we will ever send" (RFC 8841 6.1). */
static int rtcsdp_take_max_msg(rtcsdp_parse* p, wired_span v) {
  u64 n = 0;
  (void)rtcsdp_num(v, 0xffffffffu, &n);
  rtcsdp_cur_lvl(p)->max_msg = n ? (u32)n : 0xffffffffu;
  return rtcsdp_digits(v);
}

/* a=rtcp:port [address]: checked and not used (RFC 9429 5.8.2). */
static int rtcsdp_take_rtcp(rtcsdp_parse* p, wired_span v) {
  u64 port;
  (void)p;
  return rtcsdp_words(v) != 0 &&
         rtcsdp_num(rtcsdp_before(v, ' '), 65535, &port);
}

static int rtcsdp_remote_cand(wired_span v, usz* off) {
  u64        n;
  int        ok   = rtcsdp_num(rtcsdp_word(v, off), 256, &n);
  wired_span addr = rtcsdp_word(v, off);
  return ok && addr.n && rtcsdp_num(rtcsdp_word(v, off), 65535, &n);
}

/* Component, address and port of each (RFC 8839 5.2). Checked and dropped:
 * ours is the one pair the browser nominates (RFC 9429 5.8.2). */
static int rtcsdp_take_remote_cands(rtcsdp_parse* p, wired_span v) {
  usz off = 0;
  int ok  = v.n != 0;
  (void)p;
  while (ok && off < v.n) {
    ok = rtcsdp_remote_cand(v, &off);
  }
  return ok;
}

#define RTCSDP_AT_S 1 /* read at the session level */
#define RTCSDP_AT_M 2 /* read in a section */
#define RTCSDP_AT_ALL 3

static const struct {
  const char* name;
  rtcsdp_take take;
  u8          at;
} rtcsdp_attrs[] = {
    {"group", rtcsdp_take_group, RTCSDP_AT_S},
    {"ice-lite", rtcsdp_take_ice_lite, RTCSDP_AT_S},
    {"ice-options", rtcsdp_take_ice_options, RTCSDP_AT_ALL},
    {"ice-ufrag", rtcsdp_take_ufrag, RTCSDP_AT_ALL},
    {"ice-pwd", rtcsdp_take_pwd, RTCSDP_AT_ALL},
    {"fingerprint", rtcsdp_take_fp, RTCSDP_AT_ALL},
    {"setup", rtcsdp_take_setup, RTCSDP_AT_ALL},
    {"tls-id", rtcsdp_take_tls_id, RTCSDP_AT_ALL},
    {"sendrecv", rtcsdp_take_sendrecv, RTCSDP_AT_ALL},
    {"sendonly", rtcsdp_take_sendonly, RTCSDP_AT_ALL},
    {"recvonly", rtcsdp_take_recvonly, RTCSDP_AT_ALL},
    {"inactive", rtcsdp_take_inactive, RTCSDP_AT_ALL},
    {"extmap", rtcsdp_take_extmap, RTCSDP_AT_ALL},
    {"mid", rtcsdp_take_mid, RTCSDP_AT_M},
    {"msid", rtcsdp_take_msid, RTCSDP_AT_M},
    {"rtpmap", rtcsdp_take_rtpmap, RTCSDP_AT_M},
    {"fmtp", rtcsdp_take_fmtp, RTCSDP_AT_M},
    {"rtcp-fb", rtcsdp_take_fb, RTCSDP_AT_M},
    {"ssrc", rtcsdp_take_ssrc, RTCSDP_AT_M},
    {"rtcp", rtcsdp_take_rtcp, RTCSDP_AT_M},
    {"rtcp-mux", rtcsdp_take_mux, RTCSDP_AT_M},
    {"rtcp-mux-only", rtcsdp_take_mux_only, RTCSDP_AT_M},
    {"rtcp-rsize", rtcsdp_take_rsize, RTCSDP_AT_M},
    {"bundle-only", rtcsdp_take_bundle_only, RTCSDP_AT_M},
    {"candidate", rtcsdp_take_cand, RTCSDP_AT_M},
    {"remote-candidates", rtcsdp_take_remote_cands, RTCSDP_AT_M},
    {"sctp-port", rtcsdp_take_sctp_port, RTCSDP_AT_M},
    {"max-message-size", rtcsdp_take_max_msg, RTCSDP_AT_M},
};
#define RTCSDP_ATTRS (sizeof rtcsdp_attrs / sizeof *rtcsdp_attrs)

static usz rtcsdp_attr_of(wired_span name) {
  usz i = 0;
  while (i < RTCSDP_ATTRS && !wired_span_eq_cstr(name, rtcsdp_attrs[i].name)) {
    i++;
  }
  return i;
}

static int rtcsdp_attr_here(const rtcsdp_parse* p, usz i) {
  u8 level = p->cur ? RTCSDP_AT_M : RTCSDP_AT_S;
  return i < RTCSDP_ATTRS && (rtcsdp_attrs[i].at & level) != 0;
}

int rtcsdp_take_a(rtcsdp_parse* p, wired_span v) {
  wired_span name = rtcsdp_before(v, ':');
  usz        i    = rtcsdp_attr_of(name);
  if (!rtcsdp_attr_here(p, i)) {
    return rtcsdp_token(name);
  }
  return rtcsdp_attrs[i].take(p, rtcsdp_after(v, ':'));
}
