/* The browser's voice (rtc/chatrtc.h): one Opus packet of 20 ms is one
 * OBJECT_DATAGRAM, as moqtVoiceClient.ts sends them (wire.md 4). */
#include "app/moqt/dgram/moqdg.h"
#include "app/moqt/kvp/moqkvp.h"
#include "app/webrtc/rtp/opuspl.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* Samples of a 20 ms frame, and how far its RTP timestamp is from the one
 * before. */
#define CHATRTC_FRAME 960
/* Property 0x79: the frame before (moqtVoiceWire.ts). */
#define CHATRTC_PROP_PREV 0x79
/* Longest Object datagram: 1200-byte QUIC packets less their own framing. */
#define CHATRTC_DG_MAX 1150

/* The packet's Object ID: one's own count, moved by how far its sequence
 * number is from the newest. 0 in *id_ok: before the first packet. */
static u64 chatrtc_up_id(const chatrtc_up* u, const rtp_hdr* h, int* id_ok) {
  i64 id = (i64)u->next;
  if (u->have) {
    id += rtp_seq_diff(h->seq, u->rtp_seq) - 1;
  }
  *id_ok = id >= 0;
  return (u64)id;
}

/* The newest frame is the one right before h. */
static int chatrtc_up_follows(const chatrtc_up* u, const rtp_hdr* h) {
  return u->prev_n != 0 && (u16)(h->seq - u->rtp_seq) == 1 &&
         h->ts - u->ts == CHATRTC_FRAME;
}

/* Property 0x79 with the frame before, into b; empty when there is none or
 * the datagram would be too long with it. */
static wired_span chatrtc_up_copy(
    const chatrtc_up* u, const rtp_hdr* h, wired_mspan b) {
  usz    n  = 0;
  u64    t  = 0;
  moqkvp kv = {.type = CHATRTC_PROP_PREV, .is_raw = 1};
  kv.raw    = wired_span_of(u->prev, u->prev_n);
  if (chatrtc_up_follows(u, h) &&
      u->prev_n + h->payload.n + MOQDG_HDR_MAX + 8 <= CHATRTC_DG_MAX) {
    moqkvp_put(b, &n, &t, &kv);
  }
  return wired_span_of(b.p, n);
}

/* The Object's payload: u16 sequence number (the ID's low bits), frame. */
static wired_span chatrtc_up_body(const rtp_hdr* h, u64 id, wired_mspan b) {
  usz n = 2;
  be_put_be16(b.p, (u16)id);
  bytes_put(b, &n, h->payload);
  return wired_span_of(b.p, n);
}

/* h as Object id. */
static void chatrtc_up_send(
    chatrtc* c, chatrtc_sess* s, const rtp_hdr* h, u64 id) {
  u8        props[CHATRTC_DG_MAX], body[CHATRTC_DG_MAX], dg[CHATRTC_DG_MAX];
  usz       n   = 0;
  moqdg_obj g   = {.object_id = id};
  g.track_alias = (u64)chatrtc_tracks[CHATRTC_AUDIO].alias + s->me;
  g.payload     = chatrtc_up_body(h, id, wired_mspan_of(body, sizeof body));
  g.props =
      chatrtc_up_copy(&s->up_audio, h, wired_mspan_of(props, sizeof props));
  g.type = g.props.n ? 0x09 : 0x08; /* DEFAULT_PRIORITY, PROPERTIES */
  if (moqdg_put(wired_mspan_of(dg, sizeof dg), &n, &g) == MOQDATA_OK) {
    c->hub.dgram(c->hub.ctx, chatrtc_wt(s), wired_span_of(dg, n));
  }
}

/* h is the newest packet now. */
static void chatrtc_up_note(chatrtc_up* u, const rtp_hdr* h, u64 id) {
  u->have    = 1;
  u->ssrc    = h->ssrc;
  u->ts      = h->ts;
  u->rtp_seq = h->seq;
  u->next    = id + 1;
  u->prev_n  = (u16)h->payload.n;
  bytes_memcpy(u->prev, h->payload.p, h->payload.n);
}

static void chatrtc_up_obj(
    chatrtc* c, chatrtc_sess* s, const rtp_hdr* h, u64 id) {
  chatrtc_up_send(c, s, h, id);
  if (id >= s->up_audio.next) {
    chatrtc_up_note(&s->up_audio, h, id);
  }
}

/* One 20 ms packet; a new SSRC goes on after the newest Object. */
static void chatrtc_up_frame(chatrtc* c, chatrtc_sess* s, const rtp_hdr* h) {
  chatrtc_up* u = &s->up_audio;
  int         ok;
  u64         id;
  if (u->ssrc != h->ssrc) {
    u->have   = 0;
    u->prev_n = 0;
  }
  id = chatrtc_up_id(u, h, &ok);
  if (ok) {
    chatrtc_up_obj(c, s, h, id);
  }
}

static int chatrtc_up_ok(const rtp_hdr* h) {
  return h->payload.n + MOQDG_HDR_MAX + 2 <= CHATRTC_DG_MAX &&
         opuspl_samples(h->payload) == CHATRTC_FRAME;
}

static void chatrtc_up_take(chatrtc* c, chatrtc_sess* s, const rtp_hdr* h) {
  if (chatrtc_up_ok(h)) {
    chatrtc_up_frame(c, s, h);
  } else {
    c->drop_opus++;
  }
}

void chatrtc_on_rtp(void* ctx, usz peer, usz m, const rtp_hdr* h) {
  chatrtc_sess* s = chatrtc_by_peer(ctx, peer);
  if (s && m == chatrtc_line_of(s, CHATRTC_AUDIO, 0)) {
    chatrtc_up_take(ctx, s, h);
  }
}
