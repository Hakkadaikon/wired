/* How much video a browser is asked to send, and whether anybody can use a
 * key frame of it (rtc/chatrtc.h). There is one encoding for everybody, so it
 * is made small enough for the fastest viewer only: a slower one has frames
 * left out on its own path and never costs the others their quality. Where a
 * viewer is not a browser of this bridge, nothing is known about its path and
 * nothing is asked. */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* Between two looks, and the least a picture is asked to fit in. */
#define CHATRTC_BW_MS 500
#define CHATRTC_BW_MIN 300
/* One voice on the wire: Opus at 32 kbit/s and the packets around it. */
#define CHATRTC_BW_VOICE 64
/* A path nothing is known of: no limit. */
#define CHATRTC_BW_ANY 0xffffffffu

static int chatrtc_bw_is(const chatrtc_sess* s, const u8* room, u8 me) {
  return chatrtc_live(s) && s->me == me &&
         bytes_span_eq(
             wired_span_of(s->room, CHATRTC_ROOM_LEN),
             wired_span_of(room, CHATRTC_ROOM_LEN));
}

/* The session of s's participant j, 0 when it came another way. */
static const chatrtc_sess* chatrtc_bw_mate(
    const chatrtc* c, const chatrtc_sess* s, usz j) {
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    if (chatrtc_bw_is(&c->s[i], s->room, chatrtc_mate_id(s, j))) {
      return &c->s[i];
    }
  }
  return 0;
}

static u32 chatrtc_bw_live(const chatrtc_sess* t, usz kind) {
  u32 n = 0;
  for (usz j = 0; j < CHATRTC_MATES; j++) {
    n += t->mate[j].sub[kind].st == CHATRTC_SUB_LIVE;
  }
  return n;
}

/* t's path divided over the videos it watches, at least one. */
static u32 chatrtc_bw_share(const chatrtc* c, const chatrtc_sess* t) {
  u32 kbps  = c->media.send_kbps(c->media.ctx, (usz)t->peer);
  u32 voice = chatrtc_bw_live(t, CHATRTC_AUDIO) * CHATRTC_BW_VOICE;
  u32 n =
      chatrtc_bw_live(t, CHATRTC_CAMERA) + chatrtc_bw_live(t, CHATRTC_SCREEN);
  if (!kbps) {
    return CHATRTC_BW_ANY;
  }
  return (u32)u64_max(
      (kbps - u64_min(kbps, voice)) / u64_max(n, 1), CHATRTC_BW_MIN);
}

/* t is subscribed to s's track of this kind. */
static int chatrtc_bw_views(
    const chatrtc_sess* t, const chatrtc_sess* s, usz kind) {
  usz j = (usz)s->me - (s->me > t->me);
  return t->mate[j].sub[kind].st == CHATRTC_SUB_LIVE;
}

/* One that came another way is there. */
static int chatrtc_bw_stranger(const chatrtc_mate* m) {
  return (m->here >> CHATRTC_CHAT) & 1;
}

static u32 chatrtc_bw_other(const chatrtc_mate* m) {
  return chatrtc_bw_stranger(m) ? CHATRTC_BW_ANY : 0;
}

/* What s's participant j can take of its track, 0 when it watches none. */
static u32 chatrtc_bw_cap(
    const chatrtc* c, const chatrtc_sess* s, usz j, usz kind) {
  const chatrtc_sess* t = chatrtc_bw_mate(c, s, j);
  if (!t) {
    return chatrtc_bw_other(&s->mate[j]);
  }
  return chatrtc_bw_views(t, s, kind) ? chatrtc_bw_share(c, t) : 0;
}

static u32 chatrtc_bw_want(const chatrtc* c, const chatrtc_sess* s, usz kind) {
  u32 k = 0;
  for (usz j = 0; j < CHATRTC_MATES; j++) {
    k = (u32)u64_max(k, chatrtc_bw_cap(c, s, j, kind));
  }
  return k == CHATRTC_BW_ANY ? 0 : k;
}

/* t's browser would get a key frame of s's track now. */
static int chatrtc_bw_takes(
    const chatrtc* c, const chatrtc_sess* t, const chatrtc_sess* s, usz kind) {
  usz j = (usz)s->me - (s->me > t->me);
  return chatrtc_bw_views(t, s, kind) &&
         c->media.wants_video(
             c->media.ctx, (usz)t->peer, chatrtc_line_of(t, kind, j));
}

static int chatrtc_bw_uses(
    const chatrtc* c, const chatrtc_sess* s, usz j, usz kind) {
  const chatrtc_sess* t = chatrtc_bw_mate(c, s, j);
  return t ? chatrtc_bw_takes(c, t, s, kind) : chatrtc_bw_stranger(&s->mate[j]);
}

int chatrtc_bw_used(const chatrtc* c, const chatrtc_sess* s, usz kind) {
  int any = 0;
  for (usz j = 0; j < CHATRTC_MATES; j++) {
    any |= chatrtc_bw_uses(c, s, j, kind);
  }
  return any;
}

/* More than a tenth apart. */
static int chatrtc_bw_differs(u32 a, u32 b) {
  return u64_absdiff(a, b) * 10 > u64_min(a, b);
}

static void chatrtc_bw_kind(chatrtc* c, chatrtc_sess* s, usz kind) {
  chatrtc_vup* v    = &s->vup[kind - CHATRTC_CAMERA];
  u32          want = v->sid ? chatrtc_bw_want(c, s, kind) : v->limit;
  if (chatrtc_bw_differs(want, v->limit)) {
    v->limit = want;
    c->media.limit(
        c->media.ctx, (usz)s->peer, chatrtc_line_of(s, kind, 0), want);
  }
}

static void chatrtc_bw_sess(chatrtc* c, chatrtc_sess* s) {
  if (chatrtc_live(s) && s->up) {
    chatrtc_bw_kind(c, s, CHATRTC_CAMERA);
    chatrtc_bw_kind(c, s, CHATRTC_SCREEN);
  }
}

void chatrtc_bw_step(chatrtc* c) {
  if (c->now_ms < c->bw_ms) {
    return;
  }
  c->bw_ms = c->now_ms + CHATRTC_BW_MS;
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    chatrtc_bw_sess(c, &c->s[i]);
  }
}
