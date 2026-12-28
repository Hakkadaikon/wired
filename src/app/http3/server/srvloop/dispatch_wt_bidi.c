#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* How a client bidi stream is told to be WebTransport or a request. */

static void gather_wt_land(wired_srvloop* l, const stream_frame* sf);
static int  gather_wt_bidi(wired_srvloop* l, const stream_frame* sf);
static int  wt_bidi_claimed(const wired_srvloop* l, u64 id);
static int  req_type_in(const wired_srvloop_stream_slot* s);
static int  req_resent(const wired_srvloop* l, const stream_frame* sf);
static int  wt_bidi_settled(const wired_srvloop* l, const stream_frame* sf);
static int  wt_head_join(
    wired_srvloop* l, const stream_frame* sf, stream_frame* head);
static int gather_wt_joined(wired_srvloop* l, const stream_frame* sf);

static void gather_wt_land(wired_srvloop* l, const stream_frame* sf) {
  int i = srvloop_wt_slot_for(l, sf);
  if (i >= 0 && srvloop_wt_sig_ready(&l->wt_streams[i], sf)) {
    srvloop_gather_wt_one(sf, &l->wt_streams[i]);
  }
  srvloop_stray_adopt_bidi(l, sf->stream_id); /* overtook the signal */
}

static int gather_wt_bidi(wired_srvloop* l, const stream_frame* sf) {
  if (!srvloop_wt_frame_relevant(l, sf)) {
    srvloop_stray_keep_bidi(l, sf); /* may still prove to be WT */
    return 0;
  }
  gather_wt_land(l, sf);
  return 1;
}

/* Stream id is a claimed WebTransport stream, or is over. */
static int wt_bidi_claimed(const wired_srvloop* l, u64 id) {
  return wired_srvloop_wt_slot_find(l, id) >= 0 ||
         srvloop_req_closed_has(l, id);
}

/* The stream in s has shown its first frame type, and it is a request's: a
 * WebTransport stream has a slot, too, while its signal is not whole. */
static int req_type_in(const wired_srvloop_stream_slot* s) {
  wired_span got = wired_span_of(s->req_buf, bodywin_frontier(&s->body));
  return s->body.base ||
         (srvloop_head_whole(got.p, got.n, H3_STREAM_WEBTRANSPORT_BIDI) &&
          !srvloop_is_wt_stream_signal(got));
}

/* The stream in s starts with the WebTransport signal: the stray stash refused
 * its frames, and the request path stored them. They are no request; the peer
 * sends them again. */
int srvloop_slot_is_wt(const wired_srvloop_stream_slot* s) {
  return !s->body.base && srvloop_is_wt_stream_signal(wired_span_of(
                              s->req_buf, bodywin_frontier(&s->body)));
}

int srvloop_req_known(const wired_srvloop* l, u64 id) {
  int i = srvloop_stream_slot_find(l, id);
  return i >= 0 && req_type_in(&l->streams[i]);
}

/* sf resends the first bytes of one. */
static int req_resent(const wired_srvloop* l, const stream_frame* sf) {
  return !sf->offset && srvloop_req_known(l, sf->stream_id);
}

static int wt_bidi_settled(const wired_srvloop* l, const stream_frame* sf) {
  return wt_bidi_claimed(l, sf->stream_id) || req_resent(l, sf);
}

static int wt_head_join(
    wired_srvloop* l, const stream_frame* sf, stream_frame* head) {
  return wt_bidi_settled(l, sf)
             ? SRVLOOP_HEAD_NONE
             : srvloop_head_join(l, sf, H3_STREAM_WEBTRANSPORT_BIDI, head);
}

/* RFC 9000 2.2: take sf, behind its stream's signal when sf completes one
 * that came in pieces. A piece that waits is left to the request path too
 * (0): the stream may be a request. */
static int gather_wt_joined(wired_srvloop* l, const stream_frame* sf) {
  stream_frame head;
  int          r = wt_head_join(l, sf, &head);
  if (r == SRVLOOP_HEAD_JOINED) {
    gather_wt_bidi(l, &head);
  }
  return r != SRVLOOP_HEAD_WAIT && gather_wt_bidi(l, sf);
}

/* draft-ietf-webtrans-http3-15 4.3: if the walked frame at `frame` is WT bidi
 * traffic (srvloop_wt_frame_relevant), gather it into its slot. Returns 1 if it
 * was (whether or not a slot was available to hold it — matching
 * srvloop_gather_request's seen semantics). */
int srvloop_gather_wt_frame(wired_srvloop* l, u64 type, wired_span frame) {
  stream_frame sf;
  return srvloop_client_bidi_stream_of(type, frame, &sf) &&
         gather_wt_joined(l, &sf);
}
