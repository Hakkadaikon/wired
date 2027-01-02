#include "app/webrtc/sdp/rtcsdp_impl.h"

/* ---- a=group (RFC 5888 5) ---- */

static void rtcsdp_keep_bundle(rtcsdp_parse* p, wired_span mids) {
  if (!p->has_group) {
    p->has_group = 1;
    p->group     = mids;
  }
}

static void rtcsdp_keep_ls(rtcsdp_parse* p, wired_span mids) {
  if (p->o->ls_n < RTCSDP_LS_MAX) {
    p->o->ls[p->o->ls_n++] = mids;
  }
}

static void rtcsdp_keep_group(
    rtcsdp_parse* p, wired_span semantics, wired_span mids) {
  if (wired_span_eq_cstr(semantics, "BUNDLE")) {
    rtcsdp_keep_bundle(p, mids);
  } else if (wired_span_eq_cstr(semantics, "LS")) {
    rtcsdp_keep_ls(p, mids);
  }
}

int rtcsdp_take_group(rtcsdp_parse* p, wired_span v) {
  wired_span semantics = rtcsdp_before(v, ' ');
  wired_span mids      = rtcsdp_after(v, ' ');
  rtcsdp_keep_group(p, semantics, mids);
  return rtcsdp_token(semantics) && rtcsdp_words(mids) + !mids.n;
}

/* ---- the answer ---- */

/* Lip sync groups of the answer (RFC 5888 7, RFC 9429 5.3.1): those of the
 * offer, cut to sections that share a stream of ours or have none. */

/* The stream section i is sent in, empty = none. */
static wired_span rtcsdp_ls_stream(const rtcsdp_w* w, usz i) {
  int        sends = (rtcsdp_dir(w->o, w->l, i) & RTCSDP_SEND) != 0;
  wired_span s     = rtcsdp_before(w->l->msid[i], ' ');
  int        named = sends && !wired_span_eq_cstr(s, "-");
  return named ? s : wired_span_of(s.p, 0);
}

static int rtcsdp_ls_offered(const rtcsdp_w* w, wired_span group, usz i) {
  const rtcsdp_media* m = &w->o->m[i];
  return rtcsdp_has_media(m) && rtcsdp_in_group(group, m->mid);
}

static int rtcsdp_ls_with(const rtcsdp_w* w, usz i, wired_span stream) {
  wired_span has = rtcsdp_ls_stream(w, i);
  return !has.n || wired_span_eq(has, stream);
}

/* The sections of group that go with the stream of section k, a bit each. */
static u32 rtcsdp_ls_set(const rtcsdp_w* w, wired_span group, usz k) {
  wired_span stream = rtcsdp_ls_stream(w, k);
  u32        set    = 0;
  for (usz i = 0; i < w->o->n; i++) {
    int in = rtcsdp_ls_with(w, i, stream) && rtcsdp_ls_offered(w, group, i);
    set |= (u32)in << i;
  }
  return set;
}

/* The first stream that two sections agree on, 0 = none. */
static u32 rtcsdp_ls_pick(const rtcsdp_w* w, wired_span group) {
  for (usz k = 0; k < w->o->n; k++) {
    u32 set = rtcsdp_ls_set(w, group, k);
    if (set & (set - 1)) {
      return set;
    }
  }
  return 0;
}

static void rtcsdp_put_ls_mid(rtcsdp_w* w, u32 set, usz i) {
  if (set >> i & 1) {
    rtcsdp_puts(w, " ");
    rtcsdp_put(w, w->o->m[i].mid);
  }
}

static void rtcsdp_put_ls_group(rtcsdp_w* w, u32 set) {
  rtcsdp_puts(w, "a=group:LS");
  for (usz i = 0; i < w->o->n; i++) {
    rtcsdp_put_ls_mid(w, set, i);
  }
  rtcsdp_puts(w, "\r\n");
}

void rtcsdp_put_ls(rtcsdp_w* w) {
  for (usz g = 0; g < w->o->ls_n; g++) {
    u32 set = rtcsdp_ls_pick(w, w->o->ls[g]);
    if (set) {
      rtcsdp_put_ls_group(w, set);
    }
  }
}
