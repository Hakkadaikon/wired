/* The way to the hub (rtc/chatrtc.h): bytes, one control message, SETUP. */
#include "app/moqt/vi/moqvi.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

void chatrtc_to_hub(chatrtc* c, chatrtc_sess* s, u64 sid, wired_obuf* o) {
  if (chatrtc_live(s) && o->len != 0) {
    c->hub.stream(
        c->hub.ctx, chatrtc_wt(s), sid, wired_span_of(o->p, o->len), 0);
  }
}

void chatrtc_hub_reset(chatrtc* c, chatrtc_sess* s, u64 sid) {
  if (chatrtc_live(s)) {
    c->hub.reset(c->hub.ctx, chatrtc_wt(s), sid);
  }
}

void chatrtc_group_hdr(
    const chatrtc_sess* s, usz kind, u64 group, wired_obuf* o) {
  const chatrtc_track* t = &chatrtc_tracks[kind];
  moqdata_subhdr       h = {
      .type        = 0x50, /* no Properties, Subgroup 0, its first Object */
      .track_alias = (u64)t->alias + s->me,
      .group_id    = group,
      .priority    = t->prio};
  moqdata_subhdr_put(wired_mspan_of(o->p, o->cap), &o->len, &h);
}

/* Type, Length, Body (draft-23 9). */
void chatrtc_ctl_send(
    chatrtc* c, chatrtc_sess* s, u64 sid, u64 type, wired_span body) {
  u8          b[CHATRTC_CTL_MAX + 16];
  usz         n   = 0;
  wired_mspan out = wired_mspan_of(b, sizeof b);
  wired_obuf  o;
  moqvi_put(out, &n, type);
  moqvi_put(out, &n, body.n);
  bytes_put(out, &n, body);
  o = (wired_obuf){b, sizeof b, n};
  chatrtc_to_hub(c, s, sid, &o);
}

u64 chatrtc_rid_next(chatrtc_sess* s) {
  u64 rid = s->rid;
  s->rid += 2;
  return rid;
}

u64 chatrtc_uni_next(chatrtc_sess* s) {
  u64 sid = s->uni;
  s->uni += 4;
  return sid;
}

/* The AUTHORIZATION TOKEN option (draft-23 9.1.4): USE_VALUE, Token Type 0,
 * the token. */
static int chatrtc_token_put(wired_mspan out, usz* n, wired_span token) {
  static const u8 head[] = {0x03, 0x00};
  return moqvi_put(out, n, MOQCTL_OPT_AUTHORIZATION_TOKEN) &
         moqvi_put(out, n, token.n + sizeof head) &
         bytes_put(out, n, wired_span_of(head, sizeof head)) &
         bytes_put(out, n, token);
}

/* A guest's SETUP has no options. */
static usz chatrtc_setup_len(wired_span token) {
  usz opt = token.n + 2;
  return token.n ? 1 + moqvi_len(opt) + opt : 0;
}

void chatrtc_ctl_setup(chatrtc* c, chatrtc_sess* s, wired_span token) {
  wired_mspan out = wired_mspan_of(c->tx, sizeof c->tx);
  wired_obuf  o   = obuf_of(c->tx, sizeof c->tx);
  int         ok  = moqvi_put(out, &o.len, MOQCTL_T_SETUP) &
                    moqvi_put(out, &o.len, chatrtc_setup_len(token));
  if (token.n) {
    ok &= chatrtc_token_put(out, &o.len, token);
  }
  if (!ok) {
    chatrtc_fail(s, "malformed-token");
  }
  chatrtc_to_hub(c, s, chatrtc_uni_next(s), &o);
}

void chatrtc_ctl_ok(chatrtc* c, chatrtc_sess* s, u64 sid) {
  static const u8 none[] = {0}; /* no parameters, no Track Properties */
  chatrtc_ctl_send(
      c, s, sid, MOQCTL_T_REQUEST_OK, wired_span_of(none, sizeof none));
}

/* REQUEST_UPDATE with NEW_GROUP_REQUEST (draft-23 9.19.19). */
void chatrtc_ctl_new_group(
    chatrtc* c, chatrtc_sess* s, chatrtc_sub* b, u64 group) {
  u8              buf[CHATRTC_CTL_MAX];
  usz             n      = 0;
  moqtstat_update m      = {0};
  m.request_id           = chatrtc_rid_next(s);
  m.params.n             = 1;
  m.params.items[0].type = MOQCTL_PARAM_NEW_GROUP_REQUEST;
  m.params.items[0].enc  = MOQCTL_PENC_VARINT;
  m.params.items[0].vi   = group;
  b->upd                 = 1;
  moqtstat_update_encode(wired_mspan_of(buf, sizeof buf), &n, &m);
  chatrtc_ctl_send(
      c, s, b->sid, MOQTSTAT_T_REQUEST_UPDATE, wired_span_of(buf, n));
}
