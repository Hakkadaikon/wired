#include "app/webrtc/rtp/rtpjb.h"

#include "common/bytes/util/bytes.h"

void rtpjb_init(rtpjb* jb, rtpjb_slot* slots, usz n, u32 hold_ms) {
  *jb         = (rtpjb){0};
  jb->slots   = slots;
  jb->n       = n;
  jb->hold_ms = hold_ms;
  for (usz i = 0; i < n; i++) {
    slots[i].len = 0;
  }
}

static rtpjb_slot* rtpjb_at(const rtpjb* jb, u16 seq) {
  return &jb->slots[seq % jb->n];
}

/* Hand on packet next. */
static void rtpjb_emit(rtpjb* jb, const rtp_hdr* h, const rtpjb_sink* s) {
  int gap = jb->gap;
  jb->gap = 0;
  jb->next++;
  s->out(s->ctx, h, gap);
}

/* Hand on packet next from its slot; 0 when it is missing. Slots only hold
 * numbers in [next, next + n), and only packets that parsed. */
static int rtpjb_emit_held(rtpjb* jb, const rtpjb_sink* s) {
  rtpjb_slot* q = rtpjb_at(jb, jb->next);
  rtp_hdr     h;
  if (!rtp_parse(wired_span_of(q->data, q->len), &h)) {
    return 0;
  }
  q->len = 0;
  jb->held--;
  rtpjb_emit(jb, &h, s);
  return 1;
}

static void rtpjb_drain(rtpjb* jb, const rtpjb_sink* s) {
  while (rtpjb_emit_held(jb, s)) {
  }
}

/* Hand packet next on, or count it as given up. */
static void rtpjb_step(rtpjb* jb, const rtpjb_sink* s) {
  if (!rtpjb_emit_held(jb, s)) {
    jb->next++;
    jb->gap = 1;
  }
}

/* seq is outside the n numbers that have a slot. */
static int rtpjb_far(const rtpjb* jb, u16 seq) {
  return rtp_seq_diff(seq, jb->next) >= (i32)jb->n;
}

static void rtpjb_slide(rtpjb* jb, u16 seq, const rtpjb_sink* s) {
  while (jb->held && rtpjb_far(jb, seq)) {
    rtpjb_step(jb, s);
  }
}

/* Make room for seq: waiting packets go on, and what is missing before them
 * is given up. Once none waits the rest is one jump. */
static void rtpjb_reach(rtpjb* jb, u16 seq, const rtpjb_sink* s) {
  rtpjb_slide(jb, seq, s);
  if (rtpjb_far(jb, seq)) {
    jb->next = seq;
    jb->gap  = 1;
  }
}

static void rtpjb_hold(rtpjb* jb, u64 now_ms, u16 seq, wired_span pkt) {
  rtpjb_slot* q = rtpjb_at(jb, seq);
  if (q->len || pkt.n > sizeof q->data) {
    return; /* repeated, or too large for any sender we talk to */
  }
  q->ms  = now_ms;
  q->seq = seq;
  q->len = (u16)pkt.n;
  bytes_memcpy(q->data, pkt.p, pkt.n);
  jb->held++;
}

static void rtpjb_start(rtpjb* jb, u16 seq) {
  if (!jb->live) {
    jb->live = 1;
    jb->next = seq;
  }
}

/* A packet not handed on yet: in order it goes out without a copy. */
static void rtpjb_take(
    rtpjb*            jb,
    u64               now_ms,
    wired_span        pkt,
    const rtp_hdr*    h,
    const rtpjb_sink* s) {
  rtpjb_reach(jb, h->seq, s);
  if (h->seq == jb->next) {
    rtpjb_emit(jb, h, s);
  } else {
    rtpjb_hold(jb, now_ms, h->seq, pkt);
  }
  rtpjb_drain(jb, s);
}

void rtpjb_push(rtpjb* jb, u64 now_ms, wired_span pkt, const rtpjb_sink* s) {
  rtp_hdr h;
  if (!rtp_parse(pkt, &h)) {
    return;
  }
  rtpjb_start(jb, h.seq);
  if (rtp_seq_diff(h.seq, jb->next) >= 0) {
    rtpjb_take(jb, now_ms, pkt, &h, s);
  }
}

/* The first packet waiting; held must not be 0. */
static const rtpjb_slot* rtpjb_first(const rtpjb* jb) {
  u16 seq = jb->next;
  while (!rtpjb_at(jb, seq)->len) {
    seq++;
  }
  return rtpjb_at(jb, seq);
}

static int rtpjb_overdue(const rtpjb* jb, u64 now_ms) {
  return jb->held && rtpjb_first(jb)->ms + jb->hold_ms <= now_ms;
}

void rtpjb_tick(rtpjb* jb, u64 now_ms, const rtpjb_sink* s) {
  while (rtpjb_overdue(jb, now_ms)) {
    jb->next = rtpjb_first(jb)->seq;
    jb->gap  = 1;
    rtpjb_drain(jb, s);
  }
}
