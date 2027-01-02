/* Another participant's video to the browser (rtc/chatrtc.h): each chunk of
 * a frame (moqtScreenWire.ts) is one RTP packet of RFC 7741, sent as it
 * comes, without a frame buffer. After anything missing nothing goes out
 * until the next key frame, which the step asks for. */
#include "app/webrtc/rtp/vp8pl.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* An older Group is a tail, unless the newer one stood still this long: the
 * sender rejoined with a clock that is behind. */
#define CHATRTC_VDN_STALL_MS 3000

/* Something is missing: the receiver sees one lost packet. */
static void chatrtc_vdn_broken(chatrtc* c, chatrtc_vdn* v, usz peer, usz m) {
  if (!v->need) {
    c->media.skip_seq(c->media.ctx, peer, m);
  }
  v->need = 1;
}

static int chatrtc_vdn_same_frame(
    const chatrtc_vdn* v, const chatrtc_chunk* k) {
  return (k->seq == v->seq) & (k->idx == v->next) & (k->count == v->count);
}

/* k is the chunk right after the last one sent. */
static int chatrtc_vdn_next(const chatrtc_vdn* v, const chatrtc_chunk* k) {
  if (k->idx != 0) {
    return chatrtc_vdn_same_frame(v, k);
  }
  return (k->seq == (u16)(v->seq + 1)) & (v->next == v->count);
}

/* A Group's tail behind the newer one that began. */
static int chatrtc_vdn_old(
    const chatrtc* c, const chatrtc_vdn* v, const chatrtc_chunk* k, u64 group) {
  int restart = k->start & (c->now_ms - v->ms >= CHATRTC_VDN_STALL_MS);
  return v->have & (group < v->group) & !restart;
}

/* A new frame: 90 kHz from the clock, never the same twice. Frames of one
 * step count on from there, far less than a second's worth of them. The
 * PictureID counts the frames the browser gets something of (RFC 7741 4.2),
 * see chatrtc_vdn_refused. */
static void chatrtc_vdn_stamp(const chatrtc* c, chatrtc_vdn* v) {
  u32 ts = (u32)(c->now_ms * 90);
  v->ts  = v->ts - ts < 90000 ? v->ts + 1 : ts;
  v->pid = (v->pid + 1) & 0x7FFF;
}

/* k in an RTP packet: the payload descriptor (RFC 7741 4.2: X, S on the
 * frame's first; I; 15-bit PictureID) and the chunk. */
static int chatrtc_vdn_rtp(
    chatrtc* c, const chatrtc_vdn* v, usz peer, usz m, const chatrtc_chunk* k) {
  u8 b[VP8PL_DESC_LEN + CHATRTC_VDN_MAX];
  b[0] = k->idx == 0 ? 0x90 : 0x80;
  b[1] = 0x80;
  be_put_be16(b + 2, 0x8000 | v->pid);
  bytes_memcpy(b + VP8PL_DESC_LEN, k->data.p, k->data.n);
  return c->media.send_rtp(
      c->media.ctx, peer, m, v->ts, k->idx + 1 == k->count,
      wired_span_of(b, VP8PL_DESC_LEN + k->data.n));
}

/* Left out on purpose: no packet is missing for the receiver, and a frame
 * none of which went out has no PictureID. */
static void chatrtc_vdn_refused(chatrtc_vdn* v, const chatrtc_chunk* k) {
  v->pid  = (v->pid - (k->idx == 0)) & 0x7FFF;
  v->need = 1;
}

static void chatrtc_vdn_send(
    chatrtc* c, chatrtc_vdn* v, usz peer, usz m, const chatrtc_chunk* k) {
  if (k->idx == 0) {
    chatrtc_vdn_stamp(c, v);
  }
  v->seq   = k->seq;
  v->next  = (u16)(k->idx + 1);
  v->count = k->count;
  v->ms    = c->now_ms;
  if (!chatrtc_vdn_rtp(c, v, peer, m, k)) {
    chatrtc_vdn_refused(v, k);
  }
}

/* The picture is whole from here on. */
static void chatrtc_vdn_start(chatrtc_vdn* v, chatrtc_sub* b, u64 group) {
  v->have  = 1;
  v->need  = 0;
  v->group = group;
  b->ask   = 0; /* what the browser may have asked for */
}

/* k goes on with the Group shown. */
static int chatrtc_vdn_follows(
    const chatrtc_vdn* v, const chatrtc_chunk* k, u64 group) {
  return !v->need & (group == v->group) & chatrtc_vdn_next(v, k);
}

/* A malformed chunk is a missing one: one without count. */
static chatrtc_chunk chatrtc_vdn_read(wired_span p) {
  chatrtc_chunk k;
  return chatrtc_chunk_take(p, &k) ? k : (chatrtc_chunk){0};
}

/* k can go out: it begins a Group or goes on with the one shown. */
static int chatrtc_vdn_takes(
    chatrtc_vdn* v, chatrtc_sub* b, const chatrtc_chunk* k, u64 group) {
  v->known = u64_max(v->known, group + 1);
  if (k->start) {
    chatrtc_vdn_start(v, b, group);
    return 1;
  }
  return k->count && chatrtc_vdn_follows(v, k, group);
}

void chatrtc_vdn_obj(
    chatrtc* c, chatrtc_sess* s, usz j, usz kind, const chatrtc_obj* o) {
  chatrtc_chunk k = chatrtc_vdn_read(o->payload);
  chatrtc_vdn*  v = &s->mate[j].video[kind - CHATRTC_CAMERA];
  usz           m = chatrtc_line_of(s, kind, j);
  if (chatrtc_vdn_old(c, v, &k, o->group)) {
    return;
  }
  if (chatrtc_vdn_takes(v, &s->mate[j].sub[kind], &k, o->group)) {
    chatrtc_vdn_send(c, v, (usz)s->peer, m, &k);
  } else {
    chatrtc_vdn_broken(c, v, (usz)s->peer, m);
  }
}

/* The browser lost the picture (PLI): noted, the step asks. */
void chatrtc_on_keyreq(void* ctx, usz peer, usz m) {
  chatrtc_sess* s = chatrtc_by_peer(ctx, peer);
  usz           k = s ? chatrtc_line_use(&s->line, m) : CHATRTC_USES;
  if (k < CHATRTC_USES) { /* a voice's ask is not looked at */
    usz kind = CHATRTC_AUDIO + k / CHATRTC_MATES;
    s->mate[k % CHATRTC_MATES].sub[kind].ask = 1;
  }
}
