/* moqt_chat rooms: the reason table, init, stats and shared helpers
 * (room/chatroom.h). */

#include "moqt_chat/server/room/chatroom_impl.h"

/* wire.md: the close reason tokens the frontend branches on. */
static const char* const chatroom_tokens[CHATROOM_R_N] = {
    "",
    "malformed-auth",
    "expired-auth",
    "unauthorized",
    "nip05-unverified",
    "room-full",
    "id-taken",
    "no-room-slots",
    "no-such-room",
    "room-ended",
    "server-busy",
    "replaced",
    "",
    "invalid-path",
    "invalid-authority"};

static const u8 chatroom_codes[CHATROOM_R_N] = {
    0,
    CHATROOM_MALFORMED_AUTH,
    CHATROOM_EXPIRED_AUTH,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_NO_ERROR,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_NO_ERROR,
    CHATROOM_UNAUTHORIZED,
    CHATROOM_INVALID_PATH,
    CHATROOM_INVALID_AUTHORITY};

wired_span chatroom_reason_token(chatroom_reason r) {
  return wired_span_cstr(chatroom_tokens[r]);
}

u32 chatroom_reason_code(chatroom_reason r) { return chatroom_codes[r]; }

void chatroom_init(chatroom_table* t) {
  bytes_memset(t, 0, sizeof *t);
  t->lifetime_ms = 5ULL * 3600 * 1000;
  t->alone_ms    = 30ULL * 60 * 1000;
  t->empty_ms    = 60ULL * 1000;
  t->nonce_next  = 1;
}

void chatroom_refuse(
    chatroom_table* t, wired_wt_session* s, chatroom_reason r) {
  t->refused[r]++;
  t->ports.close(
      t->ports.ctx, s, chatroom_reason_code(r), chatroom_reason_token(r));
}

/* r counts against its creator and admits: verifying or live. */
int chatroom_open(const chatroom* r) {
  return r->state == CHATROOM_VERIFYING || r->state == CHATROOM_LIVE;
}

usz chatroom_free_slot(const chatroom_table* t) {
  usz i = 0;
  while (i < WIRED_MOQT_CHAT_MAX_ROOMS && t->room[i].state != CHATROOM_FREE) {
    i++;
  }
  return i;
}

static int chatroom_key_is(const chatroom_member* m, wired_span pk) {
  return m->has_pk &&
         bytes_span_eq(wired_span_of(m->pk, CHATROOM_HOST_LEN), pk);
}

usz chatroom_key_index(const chatroom* r, wired_span pk) {
  for (usz i = 0; i < r->n; i++) {
    if (chatroom_key_is(&r->m[i], pk)) {
      return i;
    }
  }
  return CHATROOM_PEOPLE;
}

int chatroom_alnum(u8 c) {
  u8 l = (u8)(c | 0x20);
  return (l >= 'a' && l <= 'z') || ascii_dec(c) >= 0;
}

int chatroom_all(wired_span s, int (*ok)(u8)) {
  for (usz i = 0; i < s.n; i++) {
    if (!ok(s.p[i])) {
      return 0;
    }
  }
  return 1;
}

void chatroom_stats(const chatroom_table* t, u32* open, u32* people) {
  u32 o = 0, p = 0;
  for (usz i = 0; i < WIRED_MOQT_CHAT_MAX_ROOMS; i++) {
    if (chatroom_open(&t->room[i])) {
      o++;
      p += t->room[i].n;
    }
  }
  *open   = o;
  *people = p;
}

void chatroom_event(
    const chatroom_table* t, usz slot, const char* what, const char* tail) {
  if (t->ports.event) {
    t->ports.event(t->ports.ctx, &t->room[slot], slot, what, tail);
  }
}
