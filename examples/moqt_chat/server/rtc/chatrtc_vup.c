/* The browser's camera and screen (rtc/chatrtc.h): a VP8 key frame opens a
 * Group on its own stream, each frame is a run of 480-byte chunks, as
 * moqtScreenClient.ts sends them (wire.md 5). A browser sends key frames
 * only when asked, so the step asks. */
#include "app/webrtc/rtp/vp8pl.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* A Group every 2 s (wire.md 5): what a late joiner waits at most. */
#define CHATRTC_GROUP_MS 2000
/* A wanted Group is asked for at once, but not more often than this. */
#define CHATRTC_WANT_MS 1000
/* No frame for this long: the track is withdrawn. */
#define CHATRTC_IDLE_MS 3000
/* RFC 6386 9.1: frame tag, start code, width, height. */
#define CHATRTC_KEY_HDR 10

void chatrtc_vup_open(chatrtc* c, chatrtc_sess* s) {
  s->vup[0].group = s->vup[1].group = c->cfg.epoch_ms + c->now_ms;
}

/* A key frame with a picture size. */
static int chatrtc_key_ok(wired_span f) {
  return f.n >= CHATRTC_KEY_HDR && vp8pl_is_key(f) &&
         chatrtc_vp8_width(f) * chatrtc_vp8_height(f) != 0;
}

/* The frame's chunks behind what o holds, handed over in deliveries of
 * c->tx's size that end between two Objects. */
static void chatrtc_frame_send(
    chatrtc*             c,
    chatrtc_sess*        s,
    u64                  sid,
    const chatrtc_frame* f,
    wired_obuf*          o) {
  for (usz i = 0; i < f->count; i++) {
    if (!obuf_fits(o, CHATRTC_CHUNK_OBJ)) {
      chatrtc_to_hub(c, s, sid, o);
      o->len = 0;
    }
    chatrtc_chunk_put(f, i, o);
  }
  chatrtc_to_hub(c, s, sid, o);
}

static void chatrtc_group_end(chatrtc* c, chatrtc_sess* s, chatrtc_vup* v) {
  if (v->sid && chatrtc_live(s)) {
    c->hub.stream(
        c->hub.ctx, chatrtc_wt(s), v->sid, wired_span_of(c->tx, 0), 1);
  }
  v->sid = 0;
}

/* The next Group's stream, its header in o. */
static void chatrtc_group_begin(
    chatrtc* c, chatrtc_sess* s, usz kind, wired_obuf* o) {
  chatrtc_vup* v = &s->vup[kind - CHATRTC_CAMERA];
  chatrtc_group_end(c, s, v);
  chatrtc_group_hdr(s, kind, v->group++, o);
  v->sid    = chatrtc_uni_next(s);
  v->want   = 0;
  v->got    = 0;
  v->due_ms = c->now_ms + CHATRTC_GROUP_MS;
}

/* After the Group: who subscribes on the announcement finds the key frame
 * in the hub's cache. */
static void chatrtc_vup_announce(
    chatrtc* c, chatrtc_sess* s, usz kind, chatrtc_vup* v) {
  if (!v->ns_sid && chatrtc_live(s)) {
    chatrtc_ctl_announce(c, s, kind, &v->ns_sid);
  }
}

static void chatrtc_vup_frame(
    chatrtc* c, chatrtc_sess* s, usz kind, chatrtc_frame* f) {
  chatrtc_vup* v = &s->vup[kind - CHATRTC_CAMERA];
  wired_obuf   o = obuf_of(c->tx, sizeof c->tx);
  if (f->key) {
    chatrtc_group_begin(c, s, kind, &o);
  }
  v->got = 1;
  if (!v->sid) { /* nothing to show it on: the step asks for a key frame */
    return;
  }
  v->seen_ms = c->now_ms;
  f->seq     = v->seq++;
  chatrtc_frame_send(c, s, v->sid, f, &o);
  chatrtc_vup_announce(c, s, kind, v);
}

/* The video kind section m sends, or 0. */
static usz chatrtc_vup_kind(const chatrtc_sess* s, usz m) {
  for (usz k = CHATRTC_CAMERA; k < CHATRTC_KINDS; k++) {
    if (m == chatrtc_line_of(s, k, 0)) {
      return k;
    }
  }
  return 0;
}

/* The chunks are counted in a u16; 0 for a frame of none or too many. */
static u16 chatrtc_frame_count(usz n) {
  usz count = (n + CHATRTC_CHUNK - 1) / CHATRTC_CHUNK;
  return count <= 0xFFFF ? (u16)count : 0;
}

/* key is not trusted: the frame itself says. */
void chatrtc_on_frame(void* ctx, usz peer, usz m, wired_span vp8, int key) {
  chatrtc_sess* s    = chatrtc_by_peer(ctx, peer);
  usz           kind = s ? chatrtc_vup_kind(s, m) : 0;
  chatrtc_frame f    = {.data = vp8, .count = chatrtc_frame_count(vp8.n)};
  (void)key;
  f.key = (u8)chatrtc_key_ok(vp8);
  if (kind * f.count != 0) { /* neither is 0 */
    chatrtc_vup_frame(ctx, s, kind, &f);
  }
}

/* --- key frames --- */

/* The periodic one. Until the track is announced nobody can have subscribed,
 * and its first Group needs a key frame; from then on it is asked for only
 * when somebody can use it. */
static int chatrtc_vup_due(
    const chatrtc* c, const chatrtc_sess* s, usz kind, const chatrtc_vup* v) {
  return (v->got & (c->now_ms >= v->due_ms)) &&
         (!v->ns_sid || chatrtc_bw_used(c, s, kind));
}

/* Or a subscriber asked: one of this bridge does so only when its path has
 * room. */
static int chatrtc_vup_asks(
    const chatrtc* c, const chatrtc_sess* s, usz kind, const chatrtc_vup* v) {
  return (v->want & (c->now_ms >= v->ask_ms)) || chatrtc_vup_due(c, s, kind, v);
}

static int chatrtc_vup_idle(const chatrtc* c, const chatrtc_vup* v) {
  return v->sid && c->now_ms - v->seen_ms >= CHATRTC_IDLE_MS;
}

/* Forgotten first: the hub ends its side of the request inside the call,
 * and the end of an announcement that stands ends the session. */
static void chatrtc_vup_withdraw(chatrtc* c, chatrtc_sess* s, chatrtc_vup* v) {
  u64 sid   = v->ns_sid;
  v->ns_sid = 0;
  chatrtc_hub_reset(c, s, sid);
}

static void chatrtc_vup_kind_step(chatrtc* c, chatrtc_sess* s, usz kind) {
  chatrtc_vup* v = &s->vup[kind - CHATRTC_CAMERA];
  if (chatrtc_vup_asks(c, s, kind, v)) {
    v->want = v->got = 0;
    v->ask_ms        = c->now_ms + CHATRTC_WANT_MS;
    v->due_ms        = c->now_ms + CHATRTC_GROUP_MS;
    c->media.ask_key(c->media.ctx, (usz)s->peer, chatrtc_line_of(s, kind, 0));
  }
  if (chatrtc_vup_idle(c, v)) {
    chatrtc_group_end(c, s, v);
    chatrtc_vup_withdraw(c, s, v);
  }
}

void chatrtc_vup_step(chatrtc* c, chatrtc_sess* s) {
  chatrtc_vup_kind_step(c, s, CHATRTC_CAMERA);
  chatrtc_vup_kind_step(c, s, CHATRTC_SCREEN);
}
