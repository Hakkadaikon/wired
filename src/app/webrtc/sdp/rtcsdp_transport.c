#include "app/webrtc/sdp/rtcsdp_impl.h"

/* ICE and DTLS attributes (RFC 8839 5, RFC 8842 4, RFC 8122 5). */

static int rtcsdp_ice_char(u8 c) { /* ALPHA, "+", "/" and the digits after it */
  return (u8)(ascii_lower(c) - 'a') < 26 || c == '+' || (u8)(c - '/') < 11;
}

/* min*256ice-char (RFC 8839 5.4). */
static int rtcsdp_ice_str(wired_span v, usz min) {
  return v.n - min <= 256 - min && rtcsdp_all(v, rtcsdp_ice_char);
}

int rtcsdp_take_ufrag(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_lvl(p)->ufrag = v;
  return rtcsdp_ice_str(v, 4);
}

int rtcsdp_take_pwd(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_lvl(p)->pwd = v;
  return rtcsdp_ice_str(v, 22);
}

/* ice-char, "-" and "_" (RFC 8842 4). */
static int rtcsdp_tls_id_char(u8 c) {
  return rtcsdp_ice_char(c) || c == '-' || c == '_';
}

int rtcsdp_tls_id(wired_span v) {
  return v.n - 20 <= 255 - 20 && rtcsdp_all(v, rtcsdp_tls_id_char);
}

int rtcsdp_take_tls_id(rtcsdp_parse* p, wired_span v) {
  rtcsdp_cur_lvl(p)->tls_id = v;
  return rtcsdp_tls_id(v);
}

int rtcsdp_take_setup(rtcsdp_parse* p, wired_span v) {
  static const struct {
    const char* name;
    u8          setup;
  } roles[] = {
      {"actpass", RTCSDP_SETUP_OK},
      {"active", RTCSDP_SETUP_OK},
      {"passive", RTCSDP_SETUP_BAD},
      {"holdconn", RTCSDP_SETUP_BAD}};
  u8 setup = RTCSDP_SETUP_NONE;
  for (usz i = 0; i < 4; i++) {
    setup |= wired_span_eq_cstr(v, roles[i].name) ? roles[i].setup : 0;
  }
  rtcsdp_cur_lvl(p)->setup = setup;
  return setup != RTCSDP_SETUP_NONE;
}

static int rtcsdp_colon_at(wired_span h, usz i) {
  return i == h.n || h.p[i] == ':';
}

/* "AB:" or the last "AB" at h.p[i], either case; -1 otherwise. */
static int rtcsdp_hex2(wired_span h, usz i) {
  int b = ascii_hex(h.p[i]) * 16 | ascii_hex(h.p[i + 1]);
  return rtcsdp_colon_at(h, i + 2) ? b : -1;
}

/* 32 bytes as AB:CD:... */
static int rtcsdp_sha256_hex(wired_span h, u8 out[32]) {
  int bad = h.n != 95;
  for (usz i = 0; !bad && i < 32; i++) {
    int b  = rtcsdp_hex2(h, 3 * i);
    bad    = b < 0;
    out[i] = (u8)b;
  }
  return !bad;
}

/* SHA-256 is what every certificate is checked with here (RFC 8122 5.1), so
 * a fingerprint by another function is skipped; of two, the first counts. */
int rtcsdp_take_fp(rtcsdp_parse* p, wired_span v) {
  rtcsdp_lvl* l    = rtcsdp_cur_lvl(p);
  wired_span  hash = rtcsdp_before(v, ' ');
  if (l->has_fp | !ascii_dns_eq(hash, wired_span_cstr("sha-256"))) {
    return rtcsdp_token(hash) && rtcsdp_words(v) == 2;
  }
  l->has_fp = 1;
  return rtcsdp_sha256_hex(rtcsdp_after(v, ' '), l->fp);
}

/* component, priority and port of a=candidate. */
static int rtcsdp_cand_nums(const wired_span w[8]) {
  u64 n;
  return rtcsdp_num(w[1], 256, &n) && rtcsdp_num(w[3], 0x7fffffff, &n) &&
         rtcsdp_num(w[5], 65535, &n);
}

/* Checked and dropped: addresses come from authenticated checks only (RFC
 * 8839 9.3), never from the offer. */
int rtcsdp_take_cand(rtcsdp_parse* p, wired_span v) {
  wired_span w[8];
  usz        off = 0;
  (void)p;
  for (usz i = 0; i < 8; i++) {
    w[i] = rtcsdp_word(v, &off);
  }
  return (rtcsdp_words(v) >= 8) & wired_span_eq_cstr(w[6], "typ") &&
         rtcsdp_cand_nums(w);
}

/* A section without a value of its own has the session's (RFC 8839 5.4, RFC
 * 8122 5). The two credentials go together. */
static void rtcsdp_inherit_ice(rtcsdp_lvl* l, const rtcsdp_lvl* s) {
  if (!l->ufrag.n && !l->pwd.n) {
    l->ufrag = s->ufrag;
    l->pwd   = s->pwd;
  }
}

static wired_span rtcsdp_or(wired_span own, wired_span session) {
  return own.n ? own : session;
}

static void rtcsdp_inherit_dtls(rtcsdp_lvl* l, const rtcsdp_lvl* s) {
  l->tls_id = rtcsdp_or(l->tls_id, s->tls_id);
  l->setup  = l->setup ? l->setup : s->setup;
  if (!l->has_fp) {
    l->has_fp = s->has_fp;
    bytes_memcpy(l->fp, s->fp, sizeof l->fp);
  }
}

static int rtcsdp_transport_ok(const rtcsdp_lvl* l) {
  int dtls = l->has_fp & (l->setup == RTCSDP_SETUP_OK);
  return dtls && l->ufrag.n && l->pwd.n;
}

int rtcsdp_transport(rtcsdp_parse* p, usz i) {
  rtcsdp_lvl* l = &p->lvl[i + 1];
  rtcsdp_inherit_ice(l, &p->lvl[0]);
  rtcsdp_inherit_dtls(l, &p->lvl[0]);
  p->o->ice_options = rtcsdp_or(l->ice_options, p->lvl[0].ice_options);
  p->o->ufrag       = l->ufrag;
  p->o->pwd         = l->pwd;
  p->o->tls_id      = l->tls_id;
  p->o->mux         = l->mux;
  p->o->mux_only    = l->mux_only;
  bytes_memcpy(p->o->fp, l->fp, sizeof l->fp);
  return rtcsdp_transport_ok(l);
}
