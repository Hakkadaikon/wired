/* A good first offer, whose sender the gate has not judged yet: into the
 * room, into the peer table, then its tracks. Whoever has to go for it goes
 * only once all of that is done. */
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

/* The gate said no to s: its reason. */
static u16 chatrtc_refuse(chatrtc* c, chatrtc_sess* s, wired_obuf* out) {
  chatrtc_say(out, 403, wired_span_of(s->reason, s->reason_n));
  chatrtc_end(c, s);
  return 403;
}

/* The answer first: with it only the id can still be refused, and that is
 * judged before the hub gives any older track of the name up. */
static u16 chatrtc_connect(
    chatrtc* c, chatrtc_sess* s, const chatrtc_ask* a, wired_obuf* out) {
  int peer = chatrtc_accept(c, s, a, out);
  if (peer < 0) {
    chatrtc_end(c, s);
    return chatrtc_say(out, 503, wired_span_cstr("no-slot"));
  }
  chatrtc_bind(s, (usz)peer, &a->line);
  chatrtc_publish(c, s);
  return chatrtc_joined(s) ? 200 : chatrtc_refuse(c, s, out);
}

/* Room and token are judged before a peer is made. */
static u16 chatrtc_enter_room(
    chatrtc* c, const chatrtc_ask* a, wired_obuf* out) {
  chatrtc_sess* s = chatrtc_open(c, a->now_ms, &a->join);
  return chatrtc_live(s) ? chatrtc_connect(c, s, a, out)
                         : chatrtc_refuse(c, s, out);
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
