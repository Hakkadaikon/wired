#include "app/http3/server/srvloop/srvloop_impl.h"

/* Record stream_id as closed (RFC 9000 3.2). An id past the 1024-index
 * window slides the window up (whole 64-index words, in one jump however
 * far) until it fits, so a release is never forgotten: the cost is that
 * every index the window
 * leaves behind counts as closed, including a long-lived stream that
 * pinned the floor (a MoQT control stream). That stream keeps working --
 * every lookup finds its live slot before consulting this set -- and an
 * index left behind that was never opened would have to arrive 1024
 * streams late, which RFC 9000 2.1's in-order id use makes implausible. */
void wired_srvloop_closed_mark(wired_srvloop_closed* w, u64 stream_id) {
  u64 idx = stream_id / 4;
  if (idx < w->floor) {
    return;
  }
  if (idx - w->floor >= 1024) {
    srvloop_closed_shift64(w, (idx - w->floor - 1024) / 64 + 1);
  }
  w->bm[(idx - w->floor) / 64] |= (u64)1 << ((idx - w->floor) % 64);
  srvloop_closed_advance(w);
}

/* 1 if stream_id was already closed (see wired_srvloop_closed_mark). */
int wired_srvloop_closed_has(const wired_srvloop_closed* w, u64 stream_id) {
  u64 idx = stream_id / 4;
  if (idx < w->floor) {
    return 1;
  }
  if (idx - w->floor >= 1024) {
    return 0;
  }
  return ((w->bm[(idx - w->floor) / 64] >> ((idx - w->floor) % 64)) & 1) != 0;
}

/* The client bidi (request + WT bidi) closed set. */
void srvloop_req_closed_mark(wired_srvloop* l, u64 stream_id) {
  srvloop_head_forget(l, stream_id);
  wired_srvloop_closed_mark(&l->req_closed, stream_id);
}

int srvloop_req_closed_has(const wired_srvloop* l, u64 stream_id) {
  return wired_srvloop_closed_has(&l->req_closed, stream_id);
}

/* Reset slot s for a fresh request on stream_id. */
static void srvloop_stream_slot_init(
    wired_srvloop_stream_slot* s, u64 stream_id) {
  s->in_use         = 1;
  s->stream_id      = stream_id;
  s->abort_code     = H3_REQUEST_CANCELLED;
  s->req_len        = 0;
  s->req_fin        = 0;
  s->req_done       = 0;
  s->req_incomplete = 0;
  s->req_over       = 0;
  s->qpack_settled  = 0;
  s->continue_len   = 0;
  srvloop_body_reset(s);
  s->req.qpack_failed = 0; /* read before any decode (RFC 9204 2.2.3) */
  /* read by srvloop_route_complete_over before any decode of this stream */
  s->req.too_large_status = 0;
}

/* Claim and reset a free slot for stream_id.
 * @return the slot index, or -1 if the table is full. */
int srvloop_stream_slot_claim(wired_srvloop* l, u64 stream_id) {
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    if (l->streams[i].in_use) {
      continue;
    }
    srvloop_stream_slot_init(&l->streams[i], stream_id);
    l->req_next_id = u64_max(l->req_next_id, stream_id + 4);
    h3_priority_init(&l->streams[i].priority);
    l->streams[i].priority_updated = 0;
    srvloop_pending_priority_consume(l, i);
    return (int)i;
  }
  return -1;
}
