/* How often offers are taken (rtc/chatrtc.h): each costs an admission and a
 * DTLS peer. */
#include "common/bytes/util/be.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* Offers over all clients. */
#define CHATRTC_OFFER_PER_S 4
#define CHATRTC_OFFER_BURST 8
/* Of one address: half, so no address alone keeps the others out. Not less:
 * behind a proxy all clients have the proxy's address. */
#define CHATRTC_FROM_PER_S (CHATRTC_OFFER_PER_S / 2)
#define CHATRTC_FROM_BURST (CHATRTC_OFFER_BURST / 2)

u64 chatrtc_from_key(const u8* addr) {
  u64 hi = be_get_be64(addr), lo = be_get_be64(addr + 8);
  /* ::/64 holds the IPv4 addresses, as ::ffff:a.b.c.d */
  return hi ? hi : lo;
}

/* from's entry, else the one not seen for the longest. */
static int chatrtc_from_better(
    const chatrtc_from* f, const chatrtc_from* old, u64 from) {
  return f->key == from || (old->key != from && f->rate.ms < old->rate.ms);
}

static chatrtc_from* chatrtc_from_slot(chatrtc* c, u64 from) {
  chatrtc_from* s = &c->froms[0];
  for (usz i = 1; i < CHATRTC_FROMS; i++) {
    if (chatrtc_from_better(&c->froms[i], s, from)) {
      s = &c->froms[i];
    }
  }
  return s;
}

int chatrtc_rate_take(chatrtc* c, u64 now_ms, u64 from) {
  chatrtc_from* f = chatrtc_from_slot(c, from);
  if (f->key != from) { /* one never seen starts full, however old the clock */
    *f = (chatrtc_from){from, {now_ms, (u64)CHATRTC_FROM_BURST * 1000}};
  }
  return tokbucket_take(
             &f->rate, now_ms, CHATRTC_FROM_PER_S, CHATRTC_FROM_BURST) &&
         tokbucket_take(
             &c->offers, now_ms, CHATRTC_OFFER_PER_S, CHATRTC_OFFER_BURST);
}
