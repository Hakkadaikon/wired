#include "app/webrtc/sdp/rtcsdp_impl.h"

/* The answer's session level, and the checks before it (RFC 3264 6, RFC 9429
 * 5.3.1). */

static void rtcsdp_put_session(rtcsdp_w* w) {
  const rtcsdp_offer* o = w->o;
  rtcsdp_puts(w, "v=0\r\no=- ");
  rtcsdp_putn(w, w->l->sess_id & 0x7fffffffffffffffull);
  rtcsdp_puts(w, " ");
  rtcsdp_putn(w, w->l->sess_ver);
  rtcsdp_puts(w, " IN IP4 0.0.0.0\r\ns=-\r\n");
  rtcsdp_put_attr(w, "t=", o->timing);
  rtcsdp_puts(w, "a=group:BUNDLE ");
  rtcsdp_put(w, o->m[o->tag].mid);
}

static void rtcsdp_put_member(rtcsdp_w* w, usz i) {
  if (w->o->m[i].ok && i != w->o->tag) {
    rtcsdp_puts(w, " ");
    rtcsdp_put(w, w->o->m[i].mid);
  }
}

/* The group's other mids, then what holds for the whole session. Firefox
 * 152's content process dies on a section with no a=fingerprint of its own or
 * from here, so that line of the tagged section is repeated. */
static void rtcsdp_put_group(rtcsdp_w* w) {
  for (usz i = 0; i < w->o->n; i++) {
    rtcsdp_put_member(w, i);
  }
  rtcsdp_puts(w, "\r\n");
  rtcsdp_put_ls(w);
  rtcsdp_puts(w, "a=ice-lite\r\na=ice-options:ice2\r\n");
  rtcsdp_put_fp(w, w->l->fp);
}

/* The other side's view of an offered direction: it receives what we send. */
static u8 rtcsdp_mirror(u8 dir) {
  return (u8)((dir & RTCSDP_SEND) << 1 | (dir & RTCSDP_RECV) >> 1);
}

int rtcsdp_has_media(const rtcsdp_media* m) {
  return m->ok && m->kind != RTCSDP_DATA;
}

static u8 rtcsdp_want(const rtcsdp_local* l, usz i) {
  return (u8)((l->ssrc[i] ? RTCSDP_SEND : 0) | (l->recv[i] ? RTCSDP_RECV : 0));
}

u8 rtcsdp_dir(const rtcsdp_offer* o, const rtcsdp_local* l, usz i) {
  const rtcsdp_media* m = &o->m[i];
  return rtcsdp_has_media(m) ? rtcsdp_mirror(m->dir) & rtcsdp_want(l, i) : 0;
}

static int rtcsdp_cands_ok(const rtcsdp_local* l) {
  return (l->cand_n - 1u < 2) & (l->cand_def < l->cand_n);
}

/* Ours may only be missing when the offer had none. */
static int rtcsdp_tls_id_ok(const rtcsdp_offer* o, const rtcsdp_local* l) {
  return l->tls_id.n ? rtcsdp_tls_id(l->tls_id) : !o->tls_id.n;
}

/* Printable names only, so that none can end its line. */
static int rtcsdp_name_ok(wired_span s) { return s.n && rtcsdp_visible(s); }

/* One or two printable words, or no name at all (RFC 8830 2). */
static int rtcsdp_msid_ok(wired_span s) {
  return !s.n || rtcsdp_visible_words(s) - 1 < 2;
}

static int rtcsdp_msids_ok(const rtcsdp_offer* o, const rtcsdp_local* l) {
  usz i = 0;
  while (i < o->n && rtcsdp_msid_ok(l->msid[i])) {
    i++;
  }
  return i == o->n;
}

static int rtcsdp_names_ok(const rtcsdp_local* l) {
  return rtcsdp_name_ok(l->ufrag) && rtcsdp_name_ok(l->pwd) &&
         rtcsdp_name_ok(l->cname);
}

static int rtcsdp_local_ok(const rtcsdp_offer* o, const rtcsdp_local* l) {
  int ids = rtcsdp_cands_ok(l) & rtcsdp_tls_id_ok(o, l);
  return ids && rtcsdp_names_ok(l) && rtcsdp_msids_ok(o, l);
}

static void rtcsdp_put_all(rtcsdp_w* w) {
  rtcsdp_put_session(w);
  rtcsdp_put_group(w);
  for (usz i = 0; i < w->o->n; i++) {
    rtcsdp_put_section(w, i);
  }
}

int rtcsdp_write_answer(
    const rtcsdp_offer* o, const rtcsdp_local* l, wired_obuf* out) {
  rtcsdp_w w     = {o, l, out, 0};
  usz      start = out->len;
  if (!rtcsdp_local_ok(o, l)) {
    return 0;
  }
  rtcsdp_put_all(&w);
  out->len = w.full ? start : out->len;
  return !w.full;
}
