/* The other participants (rtc/chatrtc.h): each step compares who is there
 * with what the browser was told and what is subscribed to, and cancels,
 * tells, subscribes and asks for key frames accordingly. */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* Refusals in a row before a track is left alone until it is announced
 * again. */
#define CHATRTC_TRIES 3
/* Between two requests for a new Group of one track. */
#define CHATRTC_ASK_MS 2000

static int chatrtc_mate_here(const chatrtc_mate* m, usz kind) {
  return (m->here >> kind) & 1;
}

/* The browser receives it on a section; chat goes over the data channel. */
static int chatrtc_line_there(const chatrtc_sess* s, usz j, usz kind) {
  return kind == CHATRTC_CHAT ||
         ((s->line.takes >> (chatrtc_use(kind) + j)) & 1);
}

/* Kind is announced (audio with the id), and the browser can take it. */
static int chatrtc_wanted(const chatrtc_sess* s, usz j, usz kind) {
  usz ns = kind == CHATRTC_AUDIO ? CHATRTC_CHAT : kind;
  return chatrtc_mate_here(&s->mate[j], ns) && chatrtc_line_there(s, j, kind);
}

static int chatrtc_sub_over(const chatrtc_sub* b, int wanted) {
  return b->st == CHATRTC_SUB_DEAD || b->stale || !wanted;
}

/* Resetting the request stream ends the subscription and, where the hub
 * ended it first, frees the stream. */
static void chatrtc_cancel(
    chatrtc* c, chatrtc_sess* s, chatrtc_sub* b, int wanted) {
  if (b->st != CHATRTC_SUB_FREE && chatrtc_sub_over(b, wanted)) {
    b->st    = CHATRTC_SUB_FREE;
    b->stale = 0;
    chatrtc_hub_reset(c, s, b->sid);
  }
}

static int chatrtc_sub_due(const chatrtc* c, const chatrtc_sub* b) {
  return b->st == CHATRTC_SUB_FREE && b->tries < CHATRTC_TRIES &&
         c->now_ms >= b->due_ms;
}

/* A new subscription to a video track starts at a key frame. */
static void chatrtc_video_reset(chatrtc_mate* m, usz kind) {
  if (chatrtc_is_video(kind)) {
    chatrtc_vdn* v = &m->video[kind - CHATRTC_CAMERA];
    v->have        = 0;
    v->known       = 0;
    v->need        = 1;
  }
}

/* The track's picture is broken, or the browser asked. */
static int chatrtc_key_lacks(const chatrtc_mate* m, usz kind) {
  return m->sub[kind].ask || m->video[kind - CHATRTC_CAMERA].need;
}

/* And the path to the browser has room for a new one: else the sender would
 * make it for nobody. */
static int chatrtc_key_wanted(
    const chatrtc* c, const chatrtc_sess* s, usz j, usz kind) {
  return chatrtc_is_video(kind) && chatrtc_key_lacks(&s->mate[j], kind) &&
         c->media.wants_video(
             c->media.ctx, (usz)s->peer, chatrtc_line_of(s, kind, j));
}

/* One question at a time, to a track that can answer it. */
static int chatrtc_may_ask(const chatrtc* c, const chatrtc_sub* b) {
  int can = b->dyn & !b->upd;
  return b->st == CHATRTC_SUB_LIVE && can && c->now_ms >= b->ask_ms;
}

static void chatrtc_key_step(chatrtc* c, chatrtc_sess* s, usz j, usz kind) {
  chatrtc_mate* m = &s->mate[j];
  chatrtc_sub*  b = &m->sub[kind];
  if (chatrtc_may_ask(c, b) && chatrtc_key_wanted(c, s, j, kind)) {
    b->ask    = 0;
    b->ask_ms = c->now_ms + CHATRTC_ASK_MS;
    chatrtc_ctl_new_group(c, s, b, m->video[kind - CHATRTC_CAMERA].known);
  }
}

static void chatrtc_track_step(chatrtc* c, chatrtc_sess* s, usz j, usz kind) {
  chatrtc_mate* m      = &s->mate[j];
  int           wanted = m->told & chatrtc_wanted(s, j, kind);
  if (wanted && chatrtc_sub_due(c, &m->sub[kind])) {
    chatrtc_video_reset(m, kind);
    chatrtc_ctl_subscribe(c, s, j, kind);
  }
  chatrtc_key_step(c, s, j, kind);
}

/* The browser hears of a participant before its messages; while the data
 * channel takes nothing, nothing is subscribed to (the history would be
 * lost). */
static void chatrtc_tell(chatrtc* c, chatrtc_sess* s, usz j) {
  chatrtc_mate* m  = &s->mate[j];
  u8            on = (u8)chatrtc_mate_here(m, CHATRTC_CHAT);
  if (m->told != on && chatrtc_msg_presence(c, s, j, on)) {
    m->told = on;
  }
}

static void chatrtc_mate_step(chatrtc* c, chatrtc_sess* s, usz j) {
  for (usz k = 0; k < CHATRTC_KINDS; k++) {
    chatrtc_cancel(c, s, &s->mate[j].sub[k], chatrtc_wanted(s, j, k));
  }
  chatrtc_tell(c, s, j);
  for (usz k = 0; k < CHATRTC_KINDS; k++) {
    chatrtc_track_step(c, s, j, k);
  }
}

void chatrtc_mates_step(chatrtc* c, chatrtc_sess* s) {
  for (usz j = 0; j < CHATRTC_MATES; j++) {
    chatrtc_mate_step(c, s, j);
  }
}
