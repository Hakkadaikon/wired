/* What a stream of the hub's, or one of our requests, carries
 * (rtc/chatrtc_rep.c). */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

static int chatrtc_tgt_pub(chatrtc_tgt* t, u64 sid) {
  for (usz k = 0; k < CHATRTC_KINDS; k++) {
    if (t->s->pub[k].sid == sid) {
      t->kind = (u8)k;
      return 1;
    }
  }
  return 0;
}

static int chatrtc_sub_is(const chatrtc_sub* b, u64 sid) {
  return b->st != CHATRTC_SUB_FREE && b->sid == sid;
}

static int chatrtc_tgt_sub(chatrtc_tgt* t, u64 sid) {
  for (usz i = 0; i < (usz)CHATRTC_MATES * CHATRTC_KINDS; i++) {
    usz          k = i % CHATRTC_KINDS;
    chatrtc_sub* b = &t->s->mate[i / CHATRTC_KINDS].sub[k];
    if (chatrtc_sub_is(b, sid)) {
      t->kind = (u8)k;
      t->sub  = b;
      return 1;
    }
  }
  return 0;
}

static int chatrtc_tgt_disc(chatrtc_tgt* t, u64 sid) {
  return t->s->subns_sid == sid;
}

static int chatrtc_tgt_ns(chatrtc_tgt* t, u64 sid) {
  const chatrtc_sess* s = t->s;
  return (s->ns_sid == sid) | (s->vup[0].ns_sid == sid) |
         (s->vup[1].ns_sid == sid);
}

static int chatrtc_tgt_ctl(chatrtc_tgt* t, u64 sid) {
  return t->s->ctl_sid == sid;
}

/* Chat's PUBLISH is stream 0, so it goes before the ids that are 0 while
 * unset. */
u8 chatrtc_tgt_find(chatrtc_tgt* t, u64 sid) {
  static const struct {
    u8 on;
    int (*is)(chatrtc_tgt* t, u64 sid);
  } who[] = {
      {CHATRTC_ON_PUB, chatrtc_tgt_pub}, {CHATRTC_ON_SUB, chatrtc_tgt_sub},
      {CHATRTC_ON_CTL, chatrtc_tgt_ctl}, {CHATRTC_ON_DISC, chatrtc_tgt_disc},
      {CHATRTC_ON_NS, chatrtc_tgt_ns},
  };
  for (usz i = 0; i < sizeof who / sizeof who[0]; i++) {
    if (who[i].is(t, sid)) {
      return who[i].on;
    }
  }
  return CHATRTC_ON_NONE;
}
