/* A good first offer, whose sender the gate has not judged yet: into the
 * room, then into the peer table. Whoever has to go for it goes only after
 * the gate took it. */
#include "common/bytes/text/text.h"
#include "common/platform/rng/rng.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* The browser's peer, or -1; out = the whole answer. */
static int chatrtc_accept(
    chatrtc* c, chatrtc_sess* s, const chatrtc_ask* a, wired_obuf* out) {
  if (!rng_bytes(s->key, sizeof s->key)) {
    return -1;
  }
  chatrtc_key_line(s, out);
  return c->media.accept(c->media.ctx, a->now_ms, a->sdp, out);
}

static u16 chatrtc_connect(
    chatrtc* c, chatrtc_sess* s, const chatrtc_ask* a, wired_obuf* out) {
  int peer = chatrtc_accept(c, s, a, out);
  if (peer < 0) {
    chatrtc_end(c, s);
    return chatrtc_say(out, 503, wired_span_cstr("no-slot"));
  }
  chatrtc_bind(s, (usz)peer, &a->line);
  return 200;
}

/* s was refused for this reason. The two below come only once the gate took
 * the link and the token. */
static int chatrtc_refused_for(const chatrtc_sess* s, const char* why) {
  return wired_span_eq_cstr(wired_span_of(s->reason, s->reason_n), why);
}

/* s is refused for the seat or the id of old, which goes for it. */
static int chatrtc_in_way(const chatrtc_sess* s, const chatrtc_sess* old) {
  int seat = chatrtc_refused_for(s, "room-full");
  int id   = chatrtc_refused_for(s, "id-taken") & (s->me == old->me);
  return (seat | id) && bytes_span_eq(
                            wired_span_of(s->room, CHATRTC_ROOM_LEN),
                            wired_span_of(old->room, CHATRTC_ROOM_LEN));
}

/* The one whose place the offer takes, once it may. */
static void chatrtc_evict(chatrtc* c, chatrtc_ask* a) {
  if (a->sess) {
    chatrtc_end(c, a->sess);
    a->sess = 0;
  }
}

/* The gate's word on the offer: joined or refused. Nobody has gone for it
 * yet, but the one that alone was in its way. */
static chatrtc_sess* chatrtc_enter_room(chatrtc* c, chatrtc_ask* a) {
  chatrtc_sess* s = chatrtc_open(c, a->now_ms, &a->join);
  if (a->sess && chatrtc_in_way(s, a->sess)) {
    chatrtc_end(c, s);
    chatrtc_evict(c, a);
    s = chatrtc_open(c, a->now_ms, &a->join);
  }
  return s;
}

u16 chatrtc_admit(chatrtc* c, chatrtc_ask* a, wired_obuf* out) {
  chatrtc_sess* s = chatrtc_enter_room(c, a);
  if (!chatrtc_joined(s)) {
    chatrtc_say(out, 403, wired_span_of(s->reason, s->reason_n));
    chatrtc_end(c, s);
    return 403;
  }
  chatrtc_evict(c, a);
  return chatrtc_connect(c, s, a, out);
}
