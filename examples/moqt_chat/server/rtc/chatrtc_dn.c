/* Another participant's voice to the browser (rtc/chatrtc.h): one Object is
 * one RTP packet whose timestamp follows the Object's sequence number. */
#include "app/moqt/kvp/moqkvp.h"
#include "app/webrtc/rtp/opuspl.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

#define CHATRTC_DN_FRAME 960
/* Property 0x79: the frame before (moqtVoiceWire.ts). */
#define CHATRTC_DN_PREV 0x79
/* A jump of this many frames (5 s), or this long without one, starts the
 * timeline anew: the sender muted, rejoined or lost its path. */
#define CHATRTC_DN_JUMP 250
#define CHATRTC_DN_PAUSE_MS 200
/* Seq and a frame of at most 1275 bytes, RFC 6716 3.4. */
#define CHATRTC_DN_MAX (2 + 1275)

/* One RTP packet, or a gap where it does not go out. */
static void chatrtc_dn_rtp(
    chatrtc* c, usz peer, usz m, u32 ts, int marker, wired_span opus) {
  if (!opuspl_samples(opus) ||
      !c->media.send_rtp(c->media.ctx, peer, m, ts, marker, opus)) {
    c->media.skip_seq(c->media.ctx, peer, m);
  }
}

/* The next Property; 1 when it is a frame, which *prev then is. */
static int chatrtc_dn_prop(
    wired_span props, usz* off, u64* type, wired_span* prev) {
  moqkvp kv;
  if (moqkvp_take(props, off, type, &kv) != MOQKVP_OK) {
    *off = props.n;
    return 0;
  }
  *prev = kv.raw;
  return kv.type == CHATRTC_DN_PREV;
}

/* The frame before, from the Object's Property 0x79; empty without. */
static wired_span chatrtc_dn_prev(wired_span props) {
  wired_span prev;
  usz        off  = 0;
  u64        type = 0;
  while (off < props.n) {
    if (chatrtc_dn_prop(props, &off, &type, &prev)) {
      return prev;
    }
  }
  return wired_span_of(props.p, 0);
}

/* n > 0 frames are missing before the one at ts: the last from the copy,
 * the others as one gap. */
static void chatrtc_dn_gap(
    chatrtc* c, usz peer, usz m, u32 ts, i32 n, wired_span copy) {
  if (n > (copy.n != 0)) {
    c->media.skip_seq(c->media.ctx, peer, m);
  }
  if (copy.n != 0) {
    chatrtc_dn_rtp(c, peer, m, ts - CHATRTC_DN_FRAME, 0, copy);
  }
}

static int chatrtc_dn_anew(const chatrtc* c, const chatrtc_dn* d, i32 step) {
  int jump = (u32)(step + CHATRTC_DN_JUMP) > 2 * CHATRTC_DN_JUMP;
  return !d->have || jump || c->now_ms - d->ms > CHATRTC_DN_PAUSE_MS;
}

/* The timestamp step frames on; where a timeline starts anew (0), as far on
 * as time went. */
static u32 chatrtc_dn_ts(const chatrtc* c, const chatrtc_dn* d, i32 step) {
  u64 frames = step ? (u64)step : u64_max((c->now_ms - d->ms) / 20, 1);
  return d->ts + (u32)frames * CHATRTC_DN_FRAME;
}

/* How many frames o is after the last one sent: 0 when it starts the
 * timeline anew, less when it is late or came twice. */
static i32 chatrtc_dn_step(
    const chatrtc* c, const chatrtc_dn* d, const chatrtc_obj* o) {
  i32 step = rtp_seq_diff(be_get_be16(o->payload.p), d->seq);
  if (chatrtc_dn_anew(c, d, step)) {
    return 0;
  }
  return step > 0 ? step : -1;
}

static void chatrtc_dn_frame(
    chatrtc* c, chatrtc_dn* d, usz peer, usz m, const chatrtc_obj* o) {
  i32 step = chatrtc_dn_step(c, d, o);
  if (step < 0) {
    return;
  }
  d->ts = chatrtc_dn_ts(c, d, step);
  if (step > 1) {
    chatrtc_dn_gap(c, peer, m, d->ts, step - 1, chatrtc_dn_prev(o->props));
  }
  d->have = 1;
  d->seq  = be_get_be16(o->payload.p);
  d->ms   = c->now_ms;
  chatrtc_dn_rtp(
      c, peer, m, d->ts, step == 0, bytes_sub(o->payload, 2, o->payload.n));
}

void chatrtc_dn_obj(
    chatrtc* c, chatrtc_sess* s, usz j, usz kind, const chatrtc_obj* o) {
  if (o->payload.n > 2 && o->payload.n <= CHATRTC_DN_MAX) {
    chatrtc_dn_frame(
        c, &s->mate[j].audio, (usz)s->peer, chatrtc_line_of(s, kind, j), o);
  }
}
