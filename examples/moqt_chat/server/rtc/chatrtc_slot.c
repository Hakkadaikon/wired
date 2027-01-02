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

/* s waits for its browser, and for longer than o does (0: none). */
static int chatrtc_waits_longer(const chatrtc_sess* s, const chatrtc_sess* o) {
  return !s->up && (!o || s->opened_ms < o->opened_ms);
}

static chatrtc_sess* chatrtc_waiting(chatrtc* c) {
  chatrtc_sess* o = 0;
  for (usz i = 0; i < CHATRTC_PEERS; i++) {
    if (chatrtc_waits_longer(&c->s[i], o)) {
      o = &c->s[i];
    }
  }
  return o;
}

static int chatrtc_evict(chatrtc* c, u64 now_ms) {
  chatrtc_sess* s = chatrtc_waiting(c);
  if (!s || now_ms < s->opened_ms + CHATRTC_EVICT_MS) {
    return 0;
  }
  chatrtc_end(c, s);
  return 1;
}

int chatrtc_make_slot(chatrtc* c, u64 now_ms) {
  return chatrtc_free_slot(c) || chatrtc_evict(c, now_ms);
}
