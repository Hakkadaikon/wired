/* Room in the bridge's session table (rtc/chatrtc.h). */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* ICE and DTLS take a few round trips; a slower browser keeps its seat as
 * long as nobody needs the slot. */
#define CHATRTC_EVICT_MS 2000

chatrtc_sess* chatrtc_free_slot(chatrtc* c) {
  for (usz i = 0; i < CHATRTC_PEERS; i++) {
    if (!c->s[i].used) {
      return &c->s[i];
    }
  }
  return 0;
}

/* s waits for its browser, after an offer of from or (any) of anyone. */
static int chatrtc_waits(const chatrtc_sess* s, u64 from, int any) {
  return (s->used & !s->up) && (any || s->from == from);
}

static usz chatrtc_waiting_n(const chatrtc* c, u64 from) {
  usz n = 0;
  for (usz i = 0; i < CHATRTC_PEERS; i++) {
    n += (usz)chatrtc_waits(&c->s[i], from, 0);
  }
  return n;
}

static chatrtc_sess* chatrtc_older(chatrtc_sess* a, chatrtc_sess* b) {
  return !a || b->opened_ms < a->opened_ms ? b : a;
}

/* The one that waits the longest, or 0. */
static chatrtc_sess* chatrtc_waiting(chatrtc* c, u64 from, int any) {
  chatrtc_sess* o = 0;
  for (usz i = 0; i < CHATRTC_PEERS; i++) {
    if (chatrtc_waits(&c->s[i], from, any)) {
      o = chatrtc_older(o, &c->s[i]);
    }
  }
  return o;
}

static int chatrtc_evict(chatrtc* c, chatrtc_sess* s, u64 now_ms) {
  if (!s || now_ms < s->opened_ms + CHATRTC_EVICT_MS) {
    return 0;
  }
  chatrtc_end(c, s);
  return 1;
}

int chatrtc_make_slot(chatrtc* c, u64 now_ms, u64 from) {
  int any = chatrtc_waiting_n(c, from) < CHATRTC_PEERS / 2;
  return (any && chatrtc_free_slot(c)) ||
         chatrtc_evict(c, chatrtc_waiting(c, from, any), now_ms);
}
