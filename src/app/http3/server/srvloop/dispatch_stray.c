#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* RFC 9000 2.2: STREAM frames arrive in any order, and a packet is
 * acknowledged whatever its frames turn out to be for. A WebTransport
 * stream is told from an ordinary request or uni stream by its leading
 * bytes alone (draft-ietf-webtrans-http3-15 4.3), so a frame that arrives
 * before them cannot be placed yet -- and a browser sends those few bytes
 * as their own packet, which is the one that gets lost. Such frames wait in
 * wired_srvloop.strays until the leading bytes arrive, then land in the
 * stream's window like any other out-of-order frame. A frame that finds no
 * room is not dropped behind an ACK: its packet goes unacknowledged
 * (strays.refused), so the peer sends the frame again. */

static int  stray_bidi_settled(const wired_srvloop* l, const stream_frame* sf);
static void stray_forget(wired_srvloop* l, u64 stream_id);
static void stray_forget_some(wired_srvloop* l, u64 stream_id);
static u64  stray_uni_end(const wired_srvloop* l, u64 stream_id);
static void stray_drain_uni(wired_srvloop* l, u64 stream_id);
static void stray_settle_uni(wired_srvloop* l, const stream_frame* sf);

/* Entry e holds a frame of stream_id. */
int srvloop_stray_is(const wired_srvloop_stray* e, u64 stream_id) {
  return e->used && e->stream_id == stream_id;
}

/* stream_id proved not to be WebTransport: its kept frames are dead copies
 * (the request or uni path took the same bytes), so their entries go free. */
static void stray_forget(wired_srvloop* l, u64 stream_id) {
  for (usz k = 0; k < WIRED_SRVLOOP_STRAY_MAX; k++) {
    wired_srvloop_stray* e    = &l->strays.e[k];
    u8                   mine = (u8)srvloop_stray_is(e, stream_id);
    e->used                   = (u8)(e->used & !mine);
    l->strays.n               = (u8)(l->strays.n - mine);
  }
}

/* RFC 9000 3.2: stream_id ended with none of its bytes still owed:
 * nothing is kept for it any more. A uni stream counts as typed from here
 * on, so a late frame of it is not kept either. */
void srvloop_stray_reset(wired_srvloop* l, u64 stream_id) {
  stray_forget_some(l, stream_id);
  srvloop_head_forget(l, stream_id);
  if (srvloop_is_uni_stream(stream_id)) {
    wired_srvloop_closed_mark(&l->uni_typed, stream_id);
    srvloop_uni_end(l, stream_id);
  }
}

/* Up to where stream_id can read its kept frames now: the QPACK decoder
 * stream reads in order, any other one here reads none, so all may go. */
static u64 stray_uni_end(const wired_srvloop* l, u64 stream_id) {
  return stream_id == l->h3.qdec_rx.stream_id ? l->h3.qdec_rx.off : ~0ull;
}

/* Take stream_id's kept frames out: decoder stream bytes are read, and a
 * FIN on a critical stream counts (RFC 9114 6.2.1). */
static void stray_drain_uni(wired_srvloop* l, u64 stream_id) {
  stream_frame kept;
  while (srvloop_stray_next(l, stream_id, stray_uni_end(l, stream_id), &kept)) {
    srvloop_gather_qpack_dec(l, &kept);
    srvloop_crit_note_fin(l, &kept);
  }
}

/* sf's stream has a known type and frames are kept: the control and QPACK
 * decoder streams take their own in order, any other stream's are let go. */
static void stray_settle_uni(wired_srvloop* l, const stream_frame* sf) {
  if (l->strays.n && !srvloop_ctrl_feed(l, sf)) {
    stray_drain_uni(l, sf->stream_id);
  }
}

/* A later frame of a client uni stream whose type is not known yet: kept.
 * A stream already typed (control, QPACK, WebTransport, or closed) is not a
 * stray -- its own reassembly, or none, takes the frame. */
void srvloop_stray_keep_uni(wired_srvloop* l, const stream_frame* sf) {
  if (srvloop_uni_stream_known(l, sf)) {
    stray_settle_uni(l, sf);
    return;
  }
  if (sf->offset != 0) {
    srvloop_stray_keep(l, sf);
  }
}

/* What sf's stream is, is known: its leading bytes were read (this is only
 * called for a frame that is not WebTransport), or it is over. A request slot
 * alone says nothing: a frame that was refused here has claimed one, too. */
static int stray_bidi_settled(const wired_srvloop* l, const stream_frame* sf) {
  return sf->offset == 0 || srvloop_req_closed_has(l, sf->stream_id) ||
         srvloop_req_known(l, sf->stream_id);
}

/* A later frame of a client bidi stream not (yet) known as WebTransport:
 * kept while the stream may still be one. The request path takes the frame
 * as well; once the leading bytes arrive and show a request, the copies here
 * are let go (route_land does it for those kept earlier in the same packet).
 */
void srvloop_stray_keep_bidi(wired_srvloop* l, const stream_frame* sf) {
  if (stray_bidi_settled(l, sf)) {
    stray_forget_some(l, sf->stream_id);
    return;
  }
  srvloop_stray_keep(l, sf);
}

/* stray_forget, skipped while nothing is kept (the usual case: this
 * runs for a request's first frame). */
static void stray_forget_some(wired_srvloop* l, u64 stream_id) {
  if (l->strays.n) {
    stray_forget(l, stream_id);
  }
}
