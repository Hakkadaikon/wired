#include "app/http3/server/srvloop/srvloop_impl.h"
#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/stream_ctl.h"

/* RFC 9000 4.1 / 4.5: the frame side of the receive accounting. Each
 * stream's highest offset is checked against the stream's own limit and
 * feeds the connection-level byte count checked against MAX_DATA; a FIN,
 * RESET_STREAM or RESET_STREAM_AT fixes its final size, and data past it or
 * a different one is a FINAL_SIZE_ERROR
 * (draft-ietf-quic-reliable-stream-reset-11 5.2 for RESET_STREAM_AT). */

typedef u64 (*rxacct_fn)(wired_srvloop* l, const framewalk_item* fr);

static u64 rxacct_stream_error(
    const wired_srvloop* l, const wired_srvloop_rxacct* e);
static u64 rxacct_grow(
    wired_srvloop* l, wired_srvloop_rxacct* e, u64 off, u64 len);
static u64 rxacct_fin(wired_srvloop_rxacct* e, const stream_frame* sf);
static u64 rxacct_stream(wired_srvloop* l, const framewalk_item* fr);
static u64 rxacct_code(wired_srvloop_rxacct* e, u64 code);
static u64 rxacct_reset_entry(
    wired_srvloop* l, wired_srvloop_rxacct* e, u64 code, u64 final_size);
static void rxacct_reliable(wired_srvloop_rxacct* e, u64 size);
static u64  rxacct_reset_fields(
    wired_srvloop* l, const reset_stream_at_frame* ra);
static u64 rxacct_reset(wired_srvloop* l, const framewalk_item* fr);
static u64 rxacct_reset_at(wired_srvloop* l, const framewalk_item* fr);
static u64 rxacct_frame(wired_srvloop* l, const framewalk_item* fr);
static u64 rxacct_conn_error(const wired_srvloop* l);

/* RFC 9000 18.2: the initial_max_stream_data_* this server advertises
 * (server_tp.c) for a stream, by the two low bits of its id (RFC 9000 2.1):
 * client bidi -> bidi_remote, server bidi -> bidi_local, client uni -> uni.
 * A server uni stream has no receive part: its frames are refused by the
 * stream-state check (STREAM_STATE_ERROR), not judged here. */
static const u64 RXACCT_INITIAL[4] = {
    STP_DEFAULT_STREAM_DATA_REMOTE,
    STP_DEFAULT_STREAM_DATA_LOCAL,
    STP_DEFAULT_STREAM_DATA_LOCAL,
    ~0ULL,
};

/* RFC 9000 4.1 / 19.10: "An endpoint MUST terminate a connection with an
 * error of type FLOW_CONTROL_ERROR if it receives more data than the
 * largest maximum stream data that it has sent for the affected stream".
 * e's highest offset is its final size once a FIN, RESET_STREAM (19.4) or
 * RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11 4) fixed it. */
static u64 rxacct_stream_error(
    const wired_srvloop* l, const wired_srvloop_rxacct* e) {
  u64 limit = u64_max(RXACCT_INITIAL[e->stream_id & 3], e->max_data);
  return l->rxacct_grant_lost || e->fs.highest <= limit
             ? 0
             : ERR_FLOW_CONTROL_ERROR;
}

/* RFC 9000 4.5: [off, off+len) received; the stream's growth counts toward
 * the connection's bytes, and every byte not received before toward
 * ackst.rx_fresh (RFC 9000 21.9). */
static u64 rxacct_grow(
    wired_srvloop* l, wired_srvloop_rxacct* e, u64 off, u64 len) {
  u64 before = e->fs.highest;
  int ok     = finalsize_data(&e->fs, off, len);
  l->rx_conn_bytes += e->fs.highest - before;
  l->ackst.rx_fresh += srvloop_rxgap_fresh(&e->gaps, before, off, off + len);
  return ok ? rxacct_stream_error(l, e) : ERR_FINAL_SIZE_ERROR;
}

/* RFC 9000 4.5: a FIN fixes the final size; one that changes it, or lands
 * below data already received, is a FINAL_SIZE_ERROR. */
static u64 rxacct_fin(wired_srvloop_rxacct* e, const stream_frame* sf) {
  return sf->fin && !finalsize_set(&e->fs, sf->offset + sf->length)
             ? ERR_FINAL_SIZE_ERROR
             : 0;
}

static u64 rxacct_stream(wired_srvloop* l, const framewalk_item* fr) {
  stream_frame          sf;
  wired_srvloop_rxacct* e;
  u64                   err;
  frame_get_stream(fr->start, fr->remaining, &sf);
  e = srvloop_rxacct_entry(l, sf.stream_id);
  if (!e) {
    return 0;
  }
  err = rxacct_grow(l, e, sf.offset, sf.length);
  return err ? err : rxacct_fin(e, &sf);
}

/* draft-ietf-quic-reliable-stream-reset-11 5.2: every RESET_STREAM and
 * RESET_STREAM_AT of a stream carries the same Application Error Code; the
 * first one is remembered, a later different one is STREAM_STATE_ERROR.
 * Also applied to RESET_STREAM pairs from a peer without reset_stream_at:
 * safe, since RFC 9000 4.5/19.4 retransmits of one reset are identical. */
static u64 rxacct_code(wired_srvloop_rxacct* e, u64 code) {
  if (e->reset_seen) {
    return e->reset_code == code ? 0 : ERR_STREAM_STATE_ERROR;
  }
  e->reset_seen = 1;
  e->reset_code = code;
  return 0;
}

/* RFC 9000 4.5 / 19.4: a reset's Final Size must match a known one and
 * cover every byte received; every byte up to it counts toward the
 * connection's bytes, sent or not. The final size is checked before the
 * error code. */
static u64 rxacct_reset_entry(
    wired_srvloop* l, wired_srvloop_rxacct* e, u64 code, u64 final_size) {
  u64 err;
  if (!finalsize_set(&e->fs, final_size)) {
    return ERR_FINAL_SIZE_ERROR;
  }
  err = rxacct_grow(l, e, final_size, 0);
  /* RFC 9000 21.9: data later sent on a RESET_STREAM'd stream is discarded,
   * so its holes are no longer bytes the application can receive. For
   * RESET_STREAM_AT the bytes below Reliable Size are still owed
   * (draft-ietf-quic-reliable-stream-reset-11 5): the ones that open the
   * stream are waited for (srvloop_reset_hold_owed), but once a slot exists
   * the reset is acted on and the rest dropped (the shortcut in
   * srvloop_reset_at_frame, dispatch_queue.c), so they are no progress.
   * shortcut: after the server sends STOP_SENDING and until the peer's
   * RESET_STREAM, fills still count as progress, up to the stream's
   * remaining credit; drop the holes there too once rxacct can tell a
   * stream whose data is discarded. */
  e->gaps = (srvloop_rxgap){0};
  return err ? err : rxacct_code(e, code);
}

/* draft-ietf-quic-reliable-stream-reset-11 5.2: a later reset may only lower
 * the Reliable Size. */
static void rxacct_reliable(wired_srvloop_rxacct* e, u64 size) {
  e->reliable = e->reset_seen ? u64_min(e->reliable, size) : size;
}

static u64 rxacct_reset_fields(
    wired_srvloop* l, const reset_stream_at_frame* ra) {
  wired_srvloop_rxacct* e = srvloop_rxacct_entry(l, ra->stream_id);
  if (!e) {
    return 0;
  }
  rxacct_reliable(e, ra->reliable_size);
  return rxacct_reset_entry(l, e, ra->error_code, ra->final_size);
}

static u64 rxacct_reset(wired_srvloop* l, const framewalk_item* fr) {
  reset_stream_frame rs;
  reset_stream_decode(fr->start, fr->remaining, &rs);
  return rxacct_reset_fields(
      l,
      &(reset_stream_at_frame){rs.stream_id, rs.error_code, rs.final_size, 0});
}

/* draft-ietf-quic-reliable-stream-reset-11 4 / 5.2: RESET_STREAM_AT is
 * accounted like RESET_STREAM. Reliable Size does not change the
 * accounting; what it does to delivery is srvloop_reset_hold_owed. */
static u64 rxacct_reset_at(wired_srvloop* l, const framewalk_item* fr) {
  reset_stream_at_frame ra;
  reset_stream_at_decode(fr->start, fr->remaining, &ra);
  return rxacct_reset_fields(l, &ra);
}

/* The frame kinds that carry stream bytes or a final size. */
static const rxacct_fn RXACCT_BY_KIND[FK_RESET_STREAM_AT + 1] = {
    [FK_STREAM]          = rxacct_stream,
    [FK_RESET_STREAM]    = rxacct_reset,
    [FK_RESET_STREAM_AT] = rxacct_reset_at,
};

static u64 rxacct_frame(wired_srvloop* l, const framewalk_item* fr) {
  rxacct_fn fn = RXACCT_BY_KIND[frame_classify(fr->type)];
  return fn ? fn(l, fr) : 0;
}

/* RFC 9000 4.1: "MUST close the connection with an error of type
 * FLOW_CONTROL_ERROR if the sender violates the advertised connection ...
 * data limits". */
static u64 rxacct_conn_error(const wired_srvloop* l) {
  return l->rx_max_data && l->rx_conn_bytes > l->rx_max_data
             ? ERR_FLOW_CONTROL_ERROR
             : 0;
}

/* Account every stream frame of an already validated payload (every frame
 * measured, so each decode succeeds); returns the first error, 0 if none. */
u64 srvloop_rxacct_payload(wired_srvloop* l, wired_span pl) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, pl.p, pl.n);
  while (framewalk_next(&it, &fr)) {
    u64 e = rxacct_frame(l, &fr);
    if (e) {
      return e;
    }
  }
  return rxacct_conn_error(l);
}

/* srvloop_rxacct_payload of a payload whose framewalk_kinds is kinds: with
 * no STREAM, RESET_STREAM or RESET_STREAM_AT the walk accounts nothing, and
 * only the connection limit is left to check. */
u64 srvloop_rxacct_kinds(wired_srvloop* l, wired_span pl, u32 kinds) {
  u32 acct = 1u << FK_STREAM | 1u << FK_RESET_STREAM | 1u << FK_RESET_STREAM_AT;
  if (!(kinds & acct)) {
    return rxacct_conn_error(l);
  }
  return srvloop_rxacct_payload(l, pl);
}
