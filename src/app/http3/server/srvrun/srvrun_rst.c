#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

static srvrun_rst* srvrun_rst_free(srvrun_conn* c);
static int         srvrun_rst_fits(usz pln);
static int         srvrun_rst_acked(const srvrun_rst* e, u64 lo, u64 hi);

/* srvrun_seal_kept, then send it with log line msg. */
void srvrun_send_kept(
    const srvrun_cfg* cfg,
    srvrun_conn*      c,
    const u8*         pl,
    usz               pln,
    const char*       msg) {
  u8         out[128];
  wired_obuf ob = obuf_of(out, sizeof out);
  if (!srvrun_seal_kept(c, pl, pln, &ob)) {
    return;
  }
  srvrun_send(cfg, c, wired_span_of(out, ob.len), msg);
}

/* RFC 9114 4.1.2: a server answering before it read the whole request
 * "SHOULD" ask with H3_NO_ERROR that the client stop sending the rest. */
void srvrun_send_stop_sending(
    const srvrun_cfg* cfg, srvrun_conn* c, u64 stream_id) {
  u8         pl[32];
  wired_obuf plb = obuf_of(pl, sizeof pl);
  srvrun_send_kept(
      cfg, c, pl, srvrun_wt_abort_stop(c, stream_id, H3_NO_ERROR, &plb, 0),
      "STOP_SENDING sent\n");
}

/* Seal e's frames as their own 1-RTT packet and send it, recording the
 * packet number its ACK will name and the deadline for the next resend
 * (backing off like a PTO, RFC 9002 6.2.1). */
void srvrun_rst_send(
    const srvrun_cfg* cfg, srvrun_conn* c, srvrun_rst* e, u64 now_ms) {
  u8         out[128];
  wired_obuf ob = obuf_of(out, sizeof out);
  e->pn         = c->l.tx_pn;
  e->due_ms =
      now_ms + srvrun_pto_deadline_ms(c, SRVRUN_PTO_MAX - (int)e->tries);
  if (!srvrun_seal_ctl(c, e->pl, e->pln, &ob)) {
    return;
  }
  srvrun_send(cfg, c, wired_span_of(out, ob.len), "control frame resent\n");
}

/* A free entry on c, or 0 when all are awaiting ACKs. */
static srvrun_rst* srvrun_rst_free(srvrun_conn* c) {
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    if (!c->rst[i].pln) {
      return &c->rst[i];
    }
  }
  return 0;
}

int srvrun_rst_room(srvrun_conn* c) { return srvrun_rst_free(c) != 0; }

/* 1 iff a payload of pln bytes can be kept (nonempty, fits pl[]). */
static int srvrun_rst_fits(usz pln) {
  return pln && pln <= sizeof(((srvrun_rst*)0)->pl);
}

void srvrun_rst_keep(srvrun_conn* c, const u8* pl, usz pln) {
  srvrun_rst* e = srvrun_rst_free(c);
  /* ponytail: the table holds every trackable stream's abort at once
   * (SRVRUN_RST_RETX), and every caller's payload fits pl[]; only more than
   * that many aborts unACKed within one RTT would find it full and go out
   * once. Raise SRVRUN_RST_RETX if that is ever seen. */
  if (!e || !srvrun_rst_fits(pln)) {
    return;
  }
  bytes_memcpy(e->pl, pl, pln);
  c->wtx.rst_none = 0;
  e->pln          = (u8)pln;
  e->tries        = SRVRUN_PTO_MAX;
  e->pn           = c->l.tx_pn;
  e->due_ms       = c->l.now_ms + srvrun_pto_deadline_ms(c, 0);
}

/* Send the type-appropriate abort frames carrying err_code as their own
 * 1-RTT packet, kept for resending until ACKed (RFC 9000 13.3: RESET_STREAM
 * and STOP_SENDING are retransmitted until acknowledged; draft-ietf-
 * webtrans-http3-15 5.3 needs resets delivered so both ends agree on which
 * streams are open). With the table full the abort still goes out once. */
void srvrun_send_wt_busy_reset(
    const srvrun_cfg* cfg, srvrun_conn* c, u64 stream_id, u64 err_code) {
  u8         pl[SRVRUN_RST_PL];
  wired_obuf plb = obuf_of(pl, sizeof pl);
  if (srvrun_wtsend_hold_reset(c, stream_id, err_code)) {
    return;
  }
  srvrun_send_kept(
      cfg, c, pl, srvrun_wt_busy_reset_payload(c, stream_id, err_code, &plb),
      "WT stream abort sent\n");
  /* RFC 9000 3.1: no STREAM frame follows a RESET_STREAM -- an unsent tail
   * past its Final Size would be a FINAL_SIZE_ERROR at the peer. */
  srvrun_wtsend_release(c, stream_id);
  srvrun_wt_send_done_mark(c, stream_id);
}

/* 1 iff w holds a reset (srvrun_wtsend.held_code1). */
static int srvrun_wtsend_held(const srvrun_wtsend* w) {
  return w && w->held_code1;
}

/* Hold the reset on w until the pump has sent its hdr-byte WT header: the
 * queue is cut to the header -- copied into roundbuf, since a view round's
 * storage is the app's again once the reset call returns -- held open (no
 * FIN, no reap as finished), and the slot leaves its session, so app calls
 * and the session-close sweep no longer reach it. */
static void srvrun_wtsend_hold(
    srvrun_conn* c, srvrun_wtsend* w, usz hdr, u64 code) {
  bytes_memcpy(w->roundbuf, w->sess.q.p, hdr);
  w->held_sid   = srvrun_wt_slot_c(c, w->wt_session_slot)->connect_stream_id;
  w->held_code1 = code + 1;
  w->wt_session_slot = -1;
  w->sess.q.p        = w->roundbuf;
  w->sess.q.len      = hdr;
  w->view_round      = 0;
  w->append_open     = 1;
  w->fin_requested   = 0;
}

/* draft-ietf-webtrans-http3-17 4.4: a WT data stream is reset with
 * RESET_STREAM_AT whose Reliable Size covers its header, so a reset before
 * the header went out waits for it (reliable-stream-reset-11 4: the pump
 * sends it under the stream and connection credit, deferring the reset as
 * long as flow control holds it). 1 when stream_id's reset is held, now or
 * by an earlier call; 0 when it can go out at once. */
int srvrun_wtsend_hold_reset(srvrun_conn* c, u64 stream_id, u64 code) {
  usz hdr;
  if (srvrun_wtsend_held(srvrun_wtsend_find(c, stream_id))) {
    return 1;
  }
  hdr = srvrun_wt_hdr_owed(c, stream_id);
  if (!hdr) {
    return 0;
  }
  srvrun_wtsend_hold(c, srvrun_wtsend_find(c, stream_id), hdr, code);
  return 1;
}

/* w holds a reset and the pump has sent its whole header. */
static int srvrun_wtsend_held_due(const srvrun_wtsend* w) {
  return w->in_use && w->held_code1 && wired_sendq_all_sent(&w->sess.q);
}

/* Send w's held reset once its header is out: STREAM [0, header) +
 * RESET_STREAM_AT with Final Size = Reliable Size = the header on a kept
 * packet (srvrun_wt_reset_frames), which also carries the retransmission
 * of any header byte lost after the slot is freed. */
static void srvrun_wtsend_send_held(
    const srvrun_cfg* cfg, srvrun_conn* c, srvrun_wtsend* w) {
  u8                 pl[SRVRUN_RST_PL];
  srvrun_wt_reset_in in = {
      w->stream_id, w->held_code1 - 1, srvrun_sess_consumed(&w->sess),
      w->held_sid};
  if (!srvrun_wtsend_held_due(w)) {
    return;
  }
  srvrun_send_kept(
      cfg, c, pl, srvrun_wt_reset_frames(c, &in, pl, sizeof pl),
      "WT stream RESET sent\n");
  w->in_use     = 0;
  w->held_code1 = 0;
}

void srvrun_wtsend_flush_held(const srvrun_cfg* cfg, srvrun_conn* c) {
  for (u64 b = srvrun_wtsend_maybe(c); b; b &= b - 1) {
    srvrun_wtsend_send_held(cfg, c, &c->wtsend[bits_ctz64(b)]);
  }
}

/* 1 iff e awaits an ACK that the range [lo, hi] carries. e->pn is a plain
 * packet number (e->pln is the in-use flag), so + 1 converts it to the
 * 1 + pn form u64_pn1_in takes. */
static int srvrun_rst_acked(const srvrun_rst* e, u64 lo, u64 hi) {
  return e->pln && u64_pn1_in(e->pn + 1, lo, hi);
}

static void srvrun_rst_ack_all(srvrun_conn* c, u64 lo, u64 hi) {
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    if (srvrun_rst_acked(&c->rst[i], lo, hi)) {
      c->rst[i].pln = 0;
    }
  }
}

/* RFC 9000 13.3: an ACK naming a kept packet ends its resends. Nothing to
 * end while no packet is kept (wtx.rst_none). */
void srvrun_rst_ack(srvrun_conn* c, u64 lo, u64 hi) {
  if (!c->wtx.rst_none) {
    srvrun_rst_ack_all(c, lo, hi);
  }
}
