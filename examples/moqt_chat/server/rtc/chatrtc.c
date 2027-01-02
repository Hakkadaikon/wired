/* The bridge's session table and step (rtc/chatrtc.h). */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* An answer the browser makes nothing of frees its seat after this. */
#define CHATRTC_UP_MS 10000

const chatrtc_track chatrtc_tracks[CHATRTC_KINDS] = {
    [CHATRTC_CHAT]   = {"", 0, 16},
    [CHATRTC_AUDIO]  = {"/audio", 4, 32},
    [CHATRTC_CAMERA] = {"/camera", 18, 128},
    [CHATRTC_SCREEN] = {"/screen", 10, 128},
};

void chatrtc_init(
    chatrtc* c, const chatrtc_cfg* cfg, chatrtc_hub hub, chatrtc_media media) {
  bytes_memset(c, 0, sizeof *c);
  c->cfg   = *cfg;
  c->hub   = hub;
  c->media = media;
}

int chatrtc_owns(const chatrtc* c, const wired_wt_session* s) {
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    if ((const void*)s == (const void*)&c->s[i]) {
      return 1;
    }
  }
  return 0;
}

static int chatrtc_is_peer(const chatrtc_sess* s, usz peer) {
  return chatrtc_live(s) && s->peer >= 0 && (usz)s->peer == peer;
}

chatrtc_sess* chatrtc_by_peer(chatrtc* c, usz peer) {
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    if (chatrtc_is_peer(&c->s[i], peer)) {
      return &c->s[i];
    }
  }
  return 0;
}

/* A session with nothing sent yet. Group IDs and message ids start from the
 * clock: they must grow over a rejoin, the hub's cache outlives a session. */
static void chatrtc_fresh(chatrtc* c, chatrtc_sess* s, const chatrtc_join* j) {
  u64 epoch = c->cfg.epoch_ms + c->now_ms;
  bytes_memset(s, 0, sizeof *s);
  s->used       = 1;
  s->peer       = -1;
  s->me         = (u8)(j->id - 1);
  s->opened_ms  = c->now_ms;
  s->from       = j->from;
  s->uni        = 2;
  s->hub_uni    = 3;
  s->chat_group = epoch;
  s->message_id = (u32)epoch;
  bytes_memcpy(s->room, j->room.p, CHATRTC_ROOM_LEN);
  chatrtc_vup_open(c, s);
}

int chatrtc_join_ok(const chatrtc_join* j) {
  return j->room.n == CHATRTC_ROOM_LEN && (u8)(j->id - 1) < CHATRTC_IDS;
}

/* The hub's answers come back inside each call: a refusal ends s. */
static void chatrtc_enter(chatrtc* c, chatrtc_sess* s, const chatrtc_join* j) {
  c->hub.open(c->hub.ctx, chatrtc_wt(s), j->path);
  chatrtc_ctl_setup(c, s, j->token);
}

void chatrtc_publish(chatrtc* c, chatrtc_sess* s) {
  for (usz k = 0; k < CHATRTC_KINDS; k++) {
    chatrtc_ctl_publish(c, s, k);
  }
}

chatrtc_sess* chatrtc_open(chatrtc* c, u64 now_ms, const chatrtc_join* j) {
  chatrtc_sess* s = chatrtc_join_ok(j) ? chatrtc_free_slot(c) : 0;
  c->now_ms       = u64_max(c->now_ms, now_ms);
  if (s) {
    chatrtc_fresh(c, s, j);
    chatrtc_enter(c, s, j);
  }
  return s;
}

int chatrtc_joined(const chatrtc_sess* s) {
  int ok = chatrtc_live(s);
  for (usz k = 0; k < CHATRTC_KINDS; k++) {
    ok &= s->pub[k].ok;
  }
  return ok;
}

void chatrtc_bind(chatrtc_sess* s, usz peer, const chatrtc_lines* l) {
  s->peer = (i32)peer;
  s->line = *l;
}

void chatrtc_end(chatrtc* c, chatrtc_sess* s) {
  s->shut = 1;
  if (s->peer >= 0) {
    c->media.close(c->media.ctx, (usz)s->peer);
  }
  c->hub.closed(c->hub.ctx, chatrtc_wt(s));
  s->used = 0;
}

void chatrtc_fail(chatrtc_sess* s, const char* why) {
  wired_span w = wired_span_of((const u8*)why, wired_cstr_len(why));
  if (!s->shut) {
    chatrtc_note_close(s, 0, w);
  }
}

void chatrtc_note_close(chatrtc_sess* s, u32 code, wired_span why) {
  s->shut     = 1;
  s->code     = code;
  s->reason_n = (u8)u64_min(why.n, sizeof s->reason);
  bytes_memcpy(s->reason, why.p, s->reason_n);
}

/* Ended, or never connected. */
static int chatrtc_over(const chatrtc* c, const chatrtc_sess* s) {
  return s->shut || (!s->up && c->now_ms - s->opened_ms >= CHATRTC_UP_MS);
}

/* The browser is there: the room may see it, and it the room. */
static void chatrtc_announce(chatrtc* c, chatrtc_sess* s) {
  if (!s->announced) {
    s->announced = 1;
    chatrtc_ctl_announce(c, s, CHATRTC_CHAT, &s->ns_sid);
    chatrtc_ctl_discover(c, s);
  }
}

/* A REQUEST_OK for every REQUEST_UPDATE (draft-23 9.5). */
static void chatrtc_answer(chatrtc* c, chatrtc_sess* s, chatrtc_pub* p) {
  while (p->owed) {
    p->owed--;
    chatrtc_ctl_ok(c, s, p->sid);
  }
}

static void chatrtc_sess_step(chatrtc* c, chatrtc_sess* s) {
  for (usz k = 0; k < CHATRTC_KINDS; k++) {
    chatrtc_answer(c, s, &s->pub[k]);
  }
  if (s->up) {
    chatrtc_announce(c, s);
    chatrtc_mates_step(c, s);
    chatrtc_vup_step(c, s);
  }
}

static void chatrtc_slot_step(chatrtc* c, chatrtc_sess* s) {
  if (!s->used) {
    return;
  }
  if (chatrtc_over(c, s)) {
    chatrtc_end(c, s);
    return;
  }
  chatrtc_sess_step(c, s);
}

/* A step may be a little behind the offer before it: each has its own
 * reading of the clock. Time here never goes back. */
void chatrtc_step(chatrtc* c, u64 now_ms) {
  c->now_ms = u64_max(c->now_ms, now_ms);
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    chatrtc_slot_step(c, &c->s[i]);
  }
  chatrtc_bw_step(c);
}

void chatrtc_on_up(void* ctx, usz peer) {
  chatrtc_sess* s = chatrtc_by_peer(ctx, peer);
  if (s) {
    s->up = 1;
  }
}

/* Only noted: the peer layer may say so from inside chatrtc_media.close or a
 * send, so from inside an io op. */
void chatrtc_on_gone(void* ctx, usz peer) {
  chatrtc_sess* s = chatrtc_by_peer(ctx, peer);
  if (s) {
    chatrtc_fail(s, "gone");
  }
}
