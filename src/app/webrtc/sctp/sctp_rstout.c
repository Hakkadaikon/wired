#include "app/webrtc/sctp/sctp_impl.h"

/* RFC 6525: our own reset requests (5.1), and the reset the peer asked
 * for once its data is in (5.2.2 E2 to E5). */

static void sctp_reset_in(sctp_call* c, sctp_stream* t) {
  u16 sid = t->sid;
  sctp_part_gone(c, t);
  sctp_rxq_purge_stream(c->s, sid, c->s->defer_tsn);
  t->in = 0;
  t->fl &= (u8) ~(SCTP_ST_DEFER | SCTP_ST_IN);
  c->io->on_reset(c->io->ctx, sid);
  sctp_rxq_drain(c, sid);
}

void sctp_rst_perform(sctp_call* c) {
  c->s->defer = 0;
  for (usz i = 0; i < c->s->nstrm; i++) {
    if (c->s->strm[i].fl & SCTP_ST_DEFER) {
      sctp_reset_in(c, &c->s->strm[i]);
    }
  }
}

/* Our request was answered: the streams go on, from SSN 0 if it worked. */
static void sctp_rst_end_one(sctp_stream* t, u32 result) {
  if (!(t->fl & SCTP_ST_RST_SENT)) {
    return;
  }
  t->fl &= (u8) ~(SCTP_ST_RST_SENT | SCTP_ST_AGAIN);
  if (result <= SCTP_R_DONE) { /* both counters, RFC 8260 2.3.2 */
    t->out  = 0;
    t->uout = 0;
  }
}

void sctp_rst_done(sctp_call* c, u32 result) {
  sctp* s          = c->s;
  s->rst_sent      = 0;
  s->rst_due       = 0;
  s->rst_waiting   = 0;
  s->tm[SCTP_TRST] = 0;
  for (usz i = 0; i < s->nstrm; i++) {
    sctp_rst_end_one(&s->strm[i], result);
  }
}

int sctp_rst_named(const sctp* s, u32 seq) {
  return s->rst_sent && seq == s->rst_seq - 1;
}

/* 5.2.2 E5: the deferred reset is done; tell the peer unasked, so it need
 * not wait for its timer. */
static u32 sctp_rst_late_seq(const sctp* s) {
  u32 last = s->rst_peer - 1;
  return s->rst_res[last % 2] == SCTP_R_PROGRESS ? last : last - 1;
}

static void sctp_rst_tell(sctp_call* c) {
  u32 seq                = sctp_rst_late_seq(c->s);
  u8* p                  = sctp_add_ctl(c, SCTP_C_RECONFIG, 0, 12);
  c->s->rst_res[seq % 2] = SCTP_R_DONE;
  if (p) {
    sctp_put_tlv(p, 16, 12);
    be_put_be32(p + 4, seq);
    be_put_be32(p + 8, SCTP_R_DONE);
  }
}

static void sctp_rst_late(sctp_call* c) {
  if (c->s->defer && sctp_tsn_le(c->s->defer_tsn, c->s->rx_cum)) {
    sctp_rst_perform(c);
    sctp_rst_tell(c);
  }
}

/* Streams wanted and drained go into the next request; returns how
 * many. */
static int sctp_rst_take(sctp_stream* t) {
  if ((t->fl & (SCTP_ST_RST_WANT | SCTP_ST_ASKED)) != SCTP_ST_RST_WANT ||
      t->pend) {
    return 0;
  }
  t->fl = (u8)((t->fl & ~SCTP_ST_RST_WANT) | SCTP_ST_RST_SENT);
  return 1;
}

static int sctp_rst_collect(sctp* s) {
  u16 n = 0;
  for (usz i = 0; i < s->nstrm; i++) {
    if (sctp_rst_take(&s->strm[i])) {
      s->rst_sid[n++] = s->strm[i].sid;
    }
  }
  s->rst_nsid = n;
  return n > 0;
}

/* 5.1.2 A4: what the peer asked for goes alone, and names its request. */
static int sctp_rst_pick(sctp* s) {
  s->rst_ack = s->rst_peer - 1;
  return sctp_ask_begin(s) || sctp_rst_collect(s);
}

/* 5.1.2, one request in flight (5.1.1). */
static void sctp_rst_begin(sctp* s) {
  if (s->rst_sent || !sctp_rst_pick(s)) {
    return;
  }
  s->rst_last = s->tx_tsn - 1;
  s->rst_seq++;
  s->rst_sent = 1;
  s->rst_due  = 1;
}

static usz sctp_rst_sids(const sctp* s, u8* out) {
  for (usz i = 0; i < s->rst_nsid; i++) {
    be_put_be16(out + 2 * i, s->rst_sid[i]);
  }
  return s->rst_nsid;
}

static void sctp_rst_write(sctp_call* c) {
  sctp* s = c->s;
  u8    b[16 + 2 * SCTP_STREAMS];
  usz   n = 16 + 2 * sctp_rst_sids(s, b + 16);
  u8*   p = sctp_add_ctl(c, SCTP_C_RECONFIG, 0, n);
  if (!p) {
    return; /* still due */
  }
  sctp_put_tlv(b, 13, n);
  be_put_be32(b + 4, s->rst_seq - 1);
  be_put_be32(b + 8, s->rst_ack);
  be_put_be32(b + 12, s->rst_last);
  bytes_memcpy(p, b, n);
  s->rst_due = 0;
  sctp_arm(c, SCTP_TRST, s->rto);
}

void sctp_rst_step(sctp_call* c) {
  if (!sctp_in(c->s, SCTP_IN_SENDS)) {
    return;
  }
  sctp_rst_late(c);
  sctp_rst_begin(c->s);
  if (c->s->rst_due) {
    sctp_rst_write(c);
  }
}

/* 5.1.1; 5.2.7 H2: no error counted after "in progress". */
void sctp_trst(sctp_call* c) {
  sctp* s = c->s;
  if (!s->rst_waiting && sctp_strike(c, SCTP_MAX_RETRANS)) {
    return;
  }
  sctp_backoff(s);
  s->rst_waiting = 0;
  s->rst_due     = 1;
}

int sctp_resetting(const sctp* s, u16 sid) {
  const sctp_stream* t = sctp_stream_find(s, sid);
  return t && (t->fl & (SCTP_ST_RST_WANT | SCTP_ST_RST_SENT));
}
