#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

/* draft-ietf-webtrans-http3-17 4.4: a reset of a server-opened stream
 * whose header has not gone out waits here for stream credit
 * (reliable-stream-reset-11 4), then carries the header reliably. */

/* w is still in its first epoch, at stream offset 0, and its FIN is not out:
 * the header may be completed without moving a final size already sent (RFC
 * 9000 4.5). */
static int srvrun_wt_hdr_open(const srvrun_wtsend* w) {
  return !w->sess.stream_base_offset &&
         (w->append_open || !wired_sendq_all_sent(&w->sess.q));
}

/* w is a session's slot whose header may still be completed
 * (srvrun_wt_hdr_open; its bytes are q.p's first bytes,
 * srvrun_wtsend_defer). */
static int srvrun_wt_hdr_slot(const srvrun_wtsend* w) {
  return w && w->wt_session_slot >= 0 && srvrun_wt_hdr_open(w);
}

/* The WT header of w's stream written into hdr (SRVRUN_WT_HDR_MAX bytes)
 * and its length, when a reset now would carry less of it than
 * RESET_STREAM_AT must (draft-ietf-webtrans-http3-17 4.4: the bytes sent so
 * far fall short); 0 when the header is out, RESET_STREAM_AT does not apply,
 * or it may no longer be completed (srvrun_wt_hdr_slot). */
static usz srvrun_wt_hdr_owed(
    const srvrun_conn* c, const srvrun_wtsend* w, u8* hdr) {
  srvrun_wt_reset_in in;
  usz                n;
  if (!srvrun_wt_hdr_slot(w)) {
    return 0;
  }
  in = (srvrun_wt_reset_in){
      w->stream_id, 0, ~(u64)0,
      srvrun_wt_slot_c(c, w->wt_session_slot)->connect_stream_id};
  n = srvrun_wt_reset_hdr(c, &in, hdr, SRVRUN_WT_HDR_MAX);
  return n > w->sess.q.cur ? n : 0;
}

/* 1 iff w has a deferred reset (srvrun_wtsend.defer_code1). */
static int srvrun_wtsend_deferred(const srvrun_wtsend* w) {
  return w && w->defer_code1;
}

/* Defer the reset on w until the pump has sent its n-byte WT header hdr:
 * the queue becomes exactly the header, written into roundbuf at stream
 * offset 0 (srvrun_wt_hdr_owed only answers for a slot still at offset 0,
 * so q.p + 0 is stream offset 0; a view round's storage is the app's again
 * once the reset call returns, and a first round shorter than the header
 * is completed), held open (no FIN, no reap as finished), and the slot
 * leaves its session, so app calls no longer reach it; the close sweep
 * reaches it once via defer_sidx1 for its STOP_SENDING. n != 0 means
 * wt_session_slot >= 0 (srvrun_wt_hdr_owed). */
static void srvrun_wtsend_defer(
    srvrun_conn* c, srvrun_wtsend* w, const u8* hdr, usz n, u64 code) {
  bytes_memcpy(w->roundbuf, hdr, n);
  w->defer_sid   = srvrun_wt_slot_c(c, w->wt_session_slot)->connect_stream_id;
  w->defer_code1 = code + 1;
  w->defer_sidx1 = w->wt_session_slot + 1;
  w->wt_session_slot  = -1;
  w->sess.q.p         = w->roundbuf;
  w->sess.q.len       = n;
  w->view_round       = 0;
  w->append_open      = 1;
  w->fin_only_pending = 0;
}

/* draft-ietf-webtrans-http3-17 4.4: a WT data stream is reset with
 * RESET_STREAM_AT whose Reliable Size covers its header, so a reset before
 * the header went out waits for it (reliable-stream-reset-11 4: the pump
 * sends it under the stream and connection credit, deferring the reset as
 * long as flow control holds it). 1 when stream_id's reset is deferred, now
 * or by an earlier call; 0 when it can go out at once. */
int srvrun_wtsend_defer_reset(srvrun_conn* c, u64 stream_id, u64 code) {
  u8             hdr[SRVRUN_WT_HDR_MAX];
  srvrun_wtsend* w = srvrun_wtsend_find(c, stream_id);
  usz            n;
  if (srvrun_wtsend_deferred(w)) {
    return 1;
  }
  n = srvrun_wt_hdr_owed(c, w, hdr);
  if (!n) {
    return 0;
  }
  srvrun_wtsend_defer(c, w, hdr, n, code);
  return 1;
}

/* w has a deferred reset and the pump has sent its whole header. */
static int srvrun_wtsend_defer_due(const srvrun_wtsend* w) {
  return w->in_use && w->defer_code1 && wired_sendq_all_sent(&w->sess.q);
}

/* Send w's deferred reset once its header is out: STREAM [0, header) +
 * RESET_STREAM_AT with Final Size = Reliable Size = the header on a kept
 * packet (srvrun_wt_reset_frames), which also carries the retransmission
 * of any header byte lost after the slot is freed. */
static void srvrun_wtsend_send_deferred(
    const srvrun_cfg* cfg, srvrun_conn* c, srvrun_wtsend* w) {
  u8                 pl[SRVRUN_RST_PL];
  srvrun_wt_reset_in in = {
      w->stream_id, w->defer_code1 - 1, srvrun_sess_consumed(&w->sess),
      w->defer_sid};
  if (!srvrun_wtsend_defer_due(w)) {
    return;
  }
  srvrun_send_kept(
      cfg, c, pl, srvrun_wt_reset_frames(c, &in, pl, sizeof pl),
      "WT stream RESET sent\n");
  srvrun_wtsend_release(c, w->stream_id);
}

void srvrun_wtsend_flush_deferred(const srvrun_cfg* cfg, srvrun_conn* c) {
  for (u64 b = srvrun_wtsend_maybe(c); b; b &= b - 1) {
    srvrun_wtsend_send_deferred(cfg, c, &c->wtsend[bits_ctz64(b)]);
  }
}
