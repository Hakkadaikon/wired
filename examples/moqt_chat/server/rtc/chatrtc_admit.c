/* A good first offer, whose sender the gate has not judged yet: into the
 * room, then into the peer table. Whoever has to go for it goes only once it
 * has its answer. */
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

static u16 chatrtc_enter_room(
    chatrtc* c, const chatrtc_ask* a, wired_obuf* out) {
  chatrtc_sess* s = chatrtc_open(c, a->now_ms, &a->join);
  if (!chatrtc_joined(s)) {
    chatrtc_say(out, 403, wired_span_of(s->reason, s->reason_n));
    chatrtc_end(c, s);
    return 403;
  }
  return chatrtc_connect(c, s, a, out);
}

/* old's seat and id count as free while the gate judges the offer, once: a
 * token is good for one try. Only an answer costs old its place. */
static u16 chatrtc_replace(
    chatrtc* c, chatrtc_sess* old, const chatrtc_ask* a, wired_obuf* out) {
  u16 st;
  c->hub.aside(c->hub.ctx, chatrtc_wt(old));
  st = chatrtc_enter_room(c, a, out);
  c->hub.settle(c->hub.ctx, st == 200);
  if (st == 200) {
    chatrtc_end(c, old);
  }
  return st;
}

u16 chatrtc_admit(chatrtc* c, const chatrtc_ask* a, wired_obuf* out) {
  return a->sess ? chatrtc_replace(c, a->sess, a, out)
                 : chatrtc_enter_room(c, a, out);
}
