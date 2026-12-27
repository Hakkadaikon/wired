#include "app/http3/server/srvrun/srvrun_impl.h"

static usz srvrun_dg_room(const srvrun_conn* c, usz cap);
static usz srvrun_dg_ack_peek(srvrun_conn* c, usz data_n, u8* pl, usz room);
static int srvrun_dg_ack_fits(const srvrun_conn* c, usz n, usz room);
static int srvrun_dg_emit(
    const srvrun_cfg* cfg, srvrun_conn* c, const wired_obuf* out, usz al);
static int srvrun_dg_build(
    const srvrun_conn*    c,
    wired_span            data,
    const dgdeliver_opts* o,
    wired_obuf*           plb);
static int srvrun_send_dg_prefixed(
    const srvrun_cfg*       cfg,
    srvrun_conn*            c,
    const wired_wt_session* s,
    wired_span              payload,
    wired_obuf*             out);
static int srvrun_send_pending_dg_slot(
    const srvrun_cfg* cfg, srvrun_conn* c, int i, wired_obuf* out);
static int srvrun_send_pending_dg_head(
    const srvrun_cfg* cfg, srvrun_conn* c, wired_obuf* out);

/* RFC 9221 5 / RFC 9000 14: the plaintext room one DATAGRAM frame may take
 * -- the validated probe's whole plaintext (srvrun_mps plus the STREAM header
 * it reserves), capped at the local buffer. A DATAGRAM cannot be split, so
 * one past this is refused instead of sent into a path that drops it. */
static usz srvrun_dg_room(const srvrun_conn* c, usz cap) {
  return (usz)u64_min(cap, srvrun_mps(c) + SRVRUN_STREAM_HDR_MAX);
}

/* 1 when the window of path slot has room for a packet of n frame bytes. */
static int srvrun_dg_window(const srvrun_conn* c, int slot, usz n) {
  return srvrun_bytes_in_flight(c, slot) + n + PMTU_OVERHEAD <=
         c->pth[slot].cc.cwnd;
}

/* Build the DATAGRAM frame into plb when the congestion window has room
 * for its packet -- frame, short header and AEAD tag (RFC 9221 5.4:
 * DATAGRAM frames are congestion controlled; a refused one stays in the
 * pending queue, and the ring checks srvrun_dg_cwnd_blocked first) and that
 * room is not kept for a late stream. A piggybacked ACK's bytes are bounded
 * before this, by srvrun_dg_ack_peek / srvrun_dg_ack_fits. */
static int srvrun_dg_build(
    const srvrun_conn*    c,
    wired_span            data,
    const dgdeliver_opts* o,
    wired_obuf*           plb) {
  return !c->stream_late && dgdeliver_frame(data, o, plb) &&
         srvrun_dg_window(c, c->l.txp, plb->len);
}

/* RFC 9221 5.4: 1 iff a DATAGRAM of len payload bytes cannot fit the
 * congestion window now (frame type + an 8-byte Length bound included).
 * Frame bytes plus PMTU_OVERHEAD: it mirrors srvrun_dg_build's window
 * check, so an entry admitted here is not refused there. A late stream has
 * the window to itself: a DATAGRAM fits into the room one ACK frees, a full
 * STREAM packet does not, so DATAGRAMs alone would take all of it. */
int srvrun_dg_cwnd_blocked(const srvrun_conn* c, int slot, usz len) {
  return c->stream_late || !srvrun_dg_window(c, slot, len + 9);
}

/* Seal one QUIC DATAGRAM (RFC 9221 5) carrying data into a 1-RTT packet and
 * send it. Unlike srvrun_send_slice/srvrun_send_goaway, there is no
 * wired_sendsess/ACK-loss bookkeeping: RFC 9221 1 DATAGRAM frames are never
 * retransmitted. max_frame_size is the peer's advertised
 * max_datagram_frame_size (sdrv_recv_client_hello populated it from the
 * real ClientHello transport parameters): dgdeliver_frame's internal
 * datagram_allowed check rejects the send outright when the
 * peer never advertised support (value 0) or when the encoded frame would
 * exceed the peer's advertised limit. Shared by the single-slot pending
 * queue below and the session-addressed ring (srvrun_dgring_drain).
 * Returns 1 if sent, 0 if the frame could not be built (too large for the
 * peer's limit, or past the validated PMTU's room, srvrun_dg_room) or the
 * congestion window has no room for it (srvrun_dg_build). */
/* RFC 9000 13.2.1: an App-space ACK still pending for c rides the
 * DATAGRAM's packet -- written at pl[0], ahead of the frame -- when both
 * fit the packet's plaintext room (the frame's type byte and an 8-byte
 * Length bound included). A hub's fan-out sends to a connection far more
 * often than that connection's own packets fall due for an ACK, so this
 * takes the place of most ACK-only packets. Returns the ACK bytes written,
 * 0 when nothing is pending or it does not fit the packet or the window
 * (the DATAGRAM then goes bare and the ACK stays pending; RFC 9002 7: the
 * ACK's bytes count in flight too). */
static usz srvrun_dg_ack_peek(srvrun_conn* c, usz data_n, u8* pl, usz room) {
  usz al = wired_srvloop_ack_peek(&c->l, pl, SRVRUN_ACK_ROOM);
  return srvrun_dg_ack_fits(c, al + data_n + 9, room) ? al : 0;
}

/* 1 when n plaintext bytes fit both the packet's room and the window. */
static int srvrun_dg_ack_fits(const srvrun_conn* c, usz n, usz room) {
  return n <= room && srvrun_dg_window(c, c->l.txp, n);
}

/* The sealed DATAGRAM packet goes out; a piggybacked ACK (al != 0) is
 * consumed only now that its carrier is on the wire. */
static int srvrun_dg_emit(
    const srvrun_cfg* cfg, srvrun_conn* c, const wired_obuf* out, usz al) {
  srvrun_send(cfg, c, wired_span_of(out->p, out->len), "DATAGRAM sent\n");
  if (al) {
    wired_srvloop_ack_mark_sent(&c->l);
  }
  return 1;
}

/* The 1-RTT send of payload pl[0..n) under the connection's next packet
 * number. */
static wired_srvloop_send_in srvrun_dg_send_in(
    srvrun_conn* c, const u8* pl, usz n) {
  return (wired_srvloop_send_in){
      srvloop_tx_dcid(&c->l),
      srvloop_take_pn(&c->l),
      -1,
      wired_span_of(pl, n),
      0,
      0,
      0,
      0};
}

int srvrun_send_datagram_now(
    const srvrun_cfg* cfg, srvrun_conn* c, wired_span data, wired_obuf* out) {
  u8             pl[SRVRUN_ACK_ROOM + 1400];
  usz            room = srvrun_dg_room(c, 1400);
  usz            al   = srvrun_dg_ack_peek(c, data.n, pl, room);
  wired_obuf     plb  = obuf_of(pl + al, room - al);
  dgdeliver_opts o    = {
      .with_length    = 1,
      .max_frame_size = c->s.sdrv.peer_max_datagram_frame_size};
  wired_srvloop_send_in sin;
  if (!srvrun_dg_build(c, data, &o, &plb)) {
    return 0;
  }
  sin = srvrun_dg_send_in(c, pl, al + plb.len);
  if (!srvloop_send_onertt_rec(&c->l, &c->s, &sin, out)) {
    return 0;
  }
  return srvrun_dg_emit(cfg, c, out, al);
}

/* RFC 9297 2.1: on the wire every HTTP Datagram carries the quarter-stream-
 * id prefix of the session it belongs to. The pending slot stores the bare
 * payload (one slot serves every session on the connection), so the prefix
 * is applied here, per target session, at send time -- the exact mirror of
 * srvrun_deliver_rx_datagram stripping it on receive. A real browser peer
 * decodes the first payload byte as that prefix and silently drops the
 * datagram when it names no session it knows. */
static int srvrun_send_dg_prefixed(
    const srvrun_cfg*       cfg,
    srvrun_conn*            c,
    const wired_wt_session* s,
    wired_span              payload,
    wired_obuf*             out) {
  u8  buf[8 + sizeof c->dg_pending_buf[0]];
  usz qn = wtwire_qsid_put(buf, sizeof buf, s->connect_stream_id);
  if (!qn) {
    return 0;
  }
  bytes_memcpy(buf + qn, payload.p, payload.n);
  out->len = 0;
  return srvrun_send_datagram_now(
      cfg, c, wired_span_of(buf, qn + payload.n), out);
}

/* One session slot's share of srvrun_send_pending_datagram: an inactive or
 * send-side-closed slot is skipped (1 -- best-effort, mirroring
 * srvrun_broadcast_to_all), an eligible one reports its send result. */
static int srvrun_send_pending_dg_slot(
    const srvrun_cfg* cfg, srvrun_conn* c, int i, wired_obuf* out) {
  wired_wt_session* s;
  usz               h = c->dg_pending_head;
  if (!srvrun_wt_is_active(c, i)) {
    return 1;
  }
  s = srvrun_wt_slot(c, i);
  if (!srvrun_wt_session_send_side_open(s)) {
    return 1;
  }
  return srvrun_send_dg_prefixed(
      cfg, c, s, wired_span_of(c->dg_pending_buf[h], c->dg_pending_len[h]),
      out);
}

/* Seal c's one pending broadcast DATAGRAM (srvrun_queue_datagram's single
 * last-writer-wins slot) once per active WT session, each with its own
 * session's qsid prefix; clears c->dg_pending when every eligible session
 * was sent to, keeps it pending on failure so a later step may retry
 * against a raised peer limit. */
static int srvrun_send_pending_dg_head(
    const srvrun_cfg* cfg, srvrun_conn* c, wired_obuf* out) {
  int ok = 1;
  for (int i = 0; i < SRVRUN_MAX_WT_SESSIONS; i++) {
    ok &= srvrun_send_pending_dg_slot(cfg, c, i, out);
  }
  return ok;
}

/* Drain c's pending queue oldest first, each entry once per active WT
 * session with its own qsid prefix (srvrun_send_pending_dg_head). Stops at
 * the first entry that fails, keeping it (and the rest) pending so a later
 * step may retry against a raised peer limit. */
int srvrun_send_pending_datagram(
    const srvrun_cfg* cfg, srvrun_conn* c, wired_obuf* out) {
  while (c->dg_pending) {
    if (!srvrun_send_pending_dg_head(cfg, c, out)) {
      return 0;
    }
    c->dg_pending_head = (c->dg_pending_head + 1) % SRVRUN_DG_PENDING_Q;
    c->dg_pending--;
  }
  return 1;
}

/* 1 if c has any active WT session (any slot), regardless of which one. */
int srvrun_wt_any_active(const srvrun_conn* c) {
  for (int i = 0; i < SRVRUN_MAX_WT_SESSIONS; i++) {
    if (srvrun_wt_is_active(c, i)) {
      return 1;
    }
  }
  return 0;
}
