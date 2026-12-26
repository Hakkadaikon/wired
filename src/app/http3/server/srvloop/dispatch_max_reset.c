#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* A peer's RESET_STREAM, RESET_STREAM_AT and STOP_SENDING: queued for the
 * runner, and held while the bytes they still owe are on the way. */

/* RFC 9000 19.4/19.5: queue one peer RESET_STREAM/STOP_SENDING at the tail
 * of l->peer_resets (wired_srvloop's own doc). Past the queue's end only
 * the count grows, so the caller sees the overflow. peer_reset_count (the
 * abuse limit) is the caller's: a replay is not a new peer frame. */
void srvloop_push_peer_reset(wired_srvloop* l, u64 id, u64 code, int is_stop) {
  if (l->peer_reset_n < WIRED_SRVLOOP_RESET_Q) {
    l->peer_resets[l->peer_reset_n] = (wired_srvloop_reset){id, code, is_stop};
  }
  l->peer_reset_n++;
}

/* The request slot a reset of stream id acts on, or -1. While the stream's
 * header is still short (srvloop_head_join) its slot is only a guess: the
 * reset waits for the header to say what the stream is. */
int srvloop_reset_slot_find(const wired_srvloop* l, u64 id) {
  return srvloop_head_held(l, id) ? -1 : srvloop_qdec_slot_find(l, id);
}

/* No WebTransport or request slot holds id yet. */
static int reset_no_slot(const wired_srvloop* l, u64 id) {
  return wired_srvloop_wt_slot_find(l, id) < 0 &&
         wired_srvloop_wt_uni_slot_find(l, id) < 0 &&
         srvloop_reset_slot_find(l, id) < 0;
}

/* A reset that owes id's first bytes (owed: srvloop_reset_owes_data)
 * before any slot holds id. */
static int reset_early(const wired_srvloop* l, u64 id, int owed) {
  return owed && reset_no_slot(l, id);
}

/* A hold on a control, QPACK or unknown uni stream is harmless: nothing
 * replays or cancels it, so it only ranks that entry last for retirement.
 * shortcut: a reset the full table could not record sets no hold, even
 * if a later frame frees an entry first; it ends like rxacct_known_slot's
 * shortcut (code lost, a request left open). */
int srvloop_reset_hold_owed(
    wired_srvloop* l, u64 type, wired_span frame, u64 id) {
  int                   owed = srvloop_reset_owes_data(type, frame);
  wired_srvloop_rxacct* e    = 0;
  if (reset_early(l, id, owed)) {
    e = srvloop_rxacct_entry(l, id);
  }
  if (e) {
    e->reset_held = e->reset_seen;
  }
  return owed;
}

/* RFC 9000 3.2, draft-ietf-quic-reliable-stream-reset-11 5: a held reset
 * (wired_srvloop_rxacct's reset_held) whose owed bytes opened an HTTP/3
 * request is applied to it like a reset of an open request
 * (srvloop_reset_cancel_slot; srvrun frees the slot and returns its credit
 * once). */
static void reset_held_request(wired_srvloop* l, wired_srvloop_rxacct* e) {
  int i = srvloop_reset_slot_find(l, e->stream_id);
  if (i >= 0) {
    srvloop_reset_cancel_slot(l, i, e->reset_code);
    e->reset_held = 0;
  }
}

static int rxacct_holds(const wired_srvloop_rxacct* e) {
  return e->in_use && e->reset_held;
}

void srvloop_reset_held_requests(wired_srvloop* l) {
  for (usz i = 0; i < WIRED_SRVLOOP_RXACCT_CAP; i++) {
    if (rxacct_holds(&l->rxacct[i])) {
      reset_held_request(l, &l->rxacct[i]);
    }
  }
}

/* The reset leaves nothing of stream id to wait for: bytes a
 * RESET_STREAM_AT still owes may bring the stream's header, but the ones of
 * a discarded stream are of no use. */
static int reset_is_final(
    wired_srvloop* l, u64 type, wired_span frame, u64 id) {
  return !srvloop_reset_owes_data(type, frame) || srvloop_head_over(l, id) ||
         srvloop_uni_discarded(l, id);
}

static void stray_reset_unless_owed(
    wired_srvloop* l, u64 type, wired_span frame, u64 id) {
  if (reset_is_final(l, type, frame, id)) {
    srvloop_stray_reset(l, id);
  }
}

/* RFC 9000 19.4/19.5: if the walked frame at `frame` is a RESET_STREAM or
 * STOP_SENDING, queue its (stream_id, error_code, kind) -- every one this
 * step, unlike srvloop_gather_one_stream_close's last-one-wins latch. l has no
 * notion of which stream id it names; the caller (srvrun.c) resolves it. */
void srvloop_gather_one_wt_reset(wired_srvloop* l, u64 type, wired_span frame) {
  reset_stream_frame rs;
  stop_sending_frame ss;
  if (srvloop_wt_reset_frame(type, frame, &rs)) {
    srvloop_push_peer_reset(l, rs.stream_id, rs.error_code, 0);
    l->peer_reset_count++;
    srvloop_crit_note_close(l, rs.stream_id); /* RFC 9114 6.2.1 */
    stray_reset_unless_owed(l, type, frame, rs.stream_id);
  }
  if (srvloop_wt_stop_frame(type, frame, &ss)) {
    srvloop_push_peer_reset(l, ss.stream_id, ss.error_code, 1);
    l->peer_reset_count++;
  }
}
