#include "app/webrtc/cc/rcsent.h"

rcsent_ent* rcsent_get(rcsent* s, u16 seq) {
  rcsent_ent* e = &s->ent[seq % RCSENT_LOG];
  return e->state != RCSENT_NONE && e->seq == seq ? e : 0;
}

void rcsent_put(rcsent* s, u64 now_ms, u16 seq, usz len) {
  s->ent[seq % RCSENT_LOG] = (rcsent_ent){
      .ms    = (u32)now_ms,
      .seq   = seq,
      .len   = (u16)len,
      .state = RCSENT_AWAY,
      .again = rcsent_get(s, seq) != 0};
}

u64 rcsent_when(const rcsent_ent* e, u64 now_ms) {
  return now_ms - (u32)((u32)now_ms - e->ms);
}

static u32 rcsent_age(rcsent_ent* e) {
  int missing = e->state == RCSENT_MISSED || e->state == RCSENT_LATE;
  e->state += (u8)missing;
  return (u32)(missing && e->state == RCSENT_LOST);
}

u32 rcsent_sweep(rcsent* s) {
  u32 lost = 0;
  for (usz i = 0; i < RCSENT_LOG; i++) {
    lost += rcsent_age(&s->ent[i]);
  }
  return lost;
}
