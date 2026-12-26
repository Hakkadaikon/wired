#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* RFC 9000 2.2: a sender may cut a stream into STREAM frames at any byte,
 * and cut it differently when it resends, so the varints that lead a stream
 * (its type, and a WebTransport stream's session id behind it) need not
 * come in one frame. The bytes of an offset-0 frame that ends inside them
 * are kept here, joined with the ones that follow, and handed on as one
 * offset-0 frame once whole: every reader of a stream's kind sees the whole
 * header or nothing. */

static wired_srvloop_head* head_open(
    wired_srvloop* l, const stream_frame* sf, u64 signal);
static wired_srvloop_head* head_for(
    wired_srvloop* l, const stream_frame* sf, u64 signal);
static usz  head_copy(wired_srvloop_head* h, const stream_frame* sf);
static int  head_add(wired_srvloop_head* h, const stream_frame* sf);
static int  head_add_stray(wired_srvloop_head* h, const wired_srvloop_stray* e);
static int  head_add_strays(const wired_srvloop* l, wired_srvloop_head* h);
static void head_fill(
    const wired_srvloop* l, wired_srvloop_head* h, const stream_frame* sf);
static int head_inside(const wired_srvloop_head* h, const stream_frame* sf);
static int head_ended(const wired_srvloop* l, const wired_srvloop_head* h);
static int head_short(
    wired_srvloop* l, wired_srvloop_head* h, const stream_frame* sf);

/* 1 if p[0..n) holds the stream's type varint and, when that is signal (the
 * WebTransport type), the session id varint behind it. */
int srvloop_head_whole(const u8* p, usz n, u64 signal) {
  wired_span s   = wired_span_of(p, n);
  usz        off = 0;
  u64        v;
  if (!varint_take(s, &off, &v)) {
    return 0;
  }
  return v != signal || varint_take(s, &off, &v);
}

/* An entry opens with an offset-0 frame that ends inside the header. */
static wired_srvloop_head* head_open(
    wired_srvloop* l, const stream_frame* sf, u64 signal) {
  if (sf->offset != 0 ||
      srvloop_head_whole(sf->data, (usz)sf->length, signal)) {
    return 0;
  }
  return srvloop_head_claim(l, sf->stream_id);
}

static wired_srvloop_head* head_for(
    wired_srvloop* l, const stream_frame* sf, u64 signal) {
  wired_srvloop_head* h = srvloop_head_find(l, sf->stream_id);
  return h ? h : head_open(l, sf, signal);
}

/* Copy what fits of sf's bytes into h, sf starting inside or right behind
 * them; the offset they end at. */
static usz head_copy(wired_srvloop_head* h, const stream_frame* sf) {
  usz off = (usz)sf->offset;
  usz end = off + (usz)u64_min(sf->length, WIRED_SRVLOOP_HEAD_CAP - off);
  bytes_memcpy(h->data + off, sf->data, end - off);
  h->fin = (u8)(h->fin | (sf->fin && off + sf->length == end));
  return end;
}

/* Join sf's bytes to h when they reach it without a gap; 1 if h grew. */
static int head_add(wired_srvloop_head* h, const stream_frame* sf) {
  usz end;
  if (sf->offset > h->n) {
    return 0;
  }
  end = head_copy(h, sf);
  if (end <= h->n) {
    return 0;
  }
  h->n = (u8)end;
  return 1;
}

static int head_add_stray(wired_srvloop_head* h, const wired_srvloop_stray* e) {
  stream_frame sf = {e->stream_id, e->offset, e->len, e->data, e->fin};
  return srvloop_stray_is(e, h->stream_id) && head_add(h, &sf);
}

/* Join what the stray stash holds of h's stream; 1 if h grew. */
static int head_add_strays(const wired_srvloop* l, wired_srvloop_head* h) {
  int grew = 0;
  for (usz k = 0; k < WIRED_SRVLOOP_STRAY_MAX; k++) {
    grew |= head_add_stray(h, &l->strays.e[k]);
  }
  return grew;
}

/* Join sf and every kept frame it leads up to. */
static void head_fill(
    const wired_srvloop* l, wired_srvloop_head* h, const stream_frame* sf) {
  head_add(h, sf);
  while (head_add_strays(l, h)) {
  }
}

/* Every byte of sf is in h. */
static int head_inside(const wired_srvloop_head* h, const stream_frame* sf) {
  return sf->offset + sf->length <= h->n;
}

/* The stream's last byte is in h: its FIN, or a RESET_STREAM_AT whose
 * Reliable Size h reaches (draft-ietf-quic-reliable-stream-reset-11 5). */
static int head_ended(const wired_srvloop* l, const wired_srvloop_head* h) {
  return h->fin || srvloop_reset_reliable_in(l, h->stream_id, h->n);
}

int srvloop_head_over(wired_srvloop* l, u64 stream_id) {
  const wired_srvloop_head* h = srvloop_head_find(l, stream_id);
  return h && head_ended(l, h);
}

/* h is still short. A stream that ended inside its header never gets a
 * kind: nothing is kept for it (RFC 9114 6.2). */
static int head_short(
    wired_srvloop* l, wired_srvloop_head* h, const stream_frame* sf) {
  if (head_ended(l, h)) {
    srvloop_stray_reset(l, h->stream_id);
    return SRVLOOP_HEAD_WAIT;
  }
  return head_inside(h, sf) ? SRVLOOP_HEAD_WAIT : SRVLOOP_HEAD_NONE;
}

int srvloop_head_join(
    wired_srvloop* l, const stream_frame* sf, u64 signal, stream_frame* head) {
  wired_srvloop_head* h = head_for(l, sf, signal);
  if (!h) {
    return SRVLOOP_HEAD_NONE;
  }
  head_fill(l, h, sf);
  if (!srvloop_head_whole(h->data, h->n, signal)) {
    return head_short(l, h, sf);
  }
  *head = (stream_frame){h->stream_id, 0, h->n, h->data, 0};
  srvloop_head_drop(l, h);
  return SRVLOOP_HEAD_JOINED;
}
