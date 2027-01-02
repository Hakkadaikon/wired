#include "app/webrtc/sctp/sctp_impl.h"

/* Sending DATA: RFC 9260 6.1, 6.3.2, 6.3.3. */

static int sctp_cwnd_open(const sctp* s) { return s->flight < s->cwnd; }

/* Lowest chunk marked for retransmission; expired ones were swept. */
static sctp_txent* sctp_rtx_first(sctp* s) {
  u32 i = s->tx_una;
  if (!s->nrtx) {
    return 0;
  }
  while (sctp_tx_at(s, i)->st != SCTP_TX_RTX) {
    i++;
  }
  return sctp_tx_at(s, i);
}

/* The stream whose first chunk goes next; expired messages are passed. */
static sctp_stream* sctp_new_first(sctp_call* c) {
  sctp_stream* t = sctp_sched_pick(c->s);
  while (t && sctp_tx_expired(c, &c->s->txq[t->head])) {
    sctp_tx_abandon_new(c->s, t);
    t = sctp_sched_pick(c->s);
  }
  return t;
}

/* 6.1 rule A: whole chunks or nothing, which also avoids silly windows. */
static sctp_txent* sctp_if_open(const sctp* s, sctp_txent* e) {
  return s->rwnd >= e->len || s->probe ? e : 0;
}

static sctp_txent* sctp_pick_new(sctp_call* c) {
  sctp_stream* t = sctp_new_first(c);
  return t ? sctp_if_open(c->s, &c->s->txq[t->head]) : 0;
}

/* 6.1 rule C: retransmissions first, which also keeps TSNs ascending. */
static sctp_txent* sctp_pick(sctp_call* c) {
  sctp* s    = c->s;
  int   open = sctp_cwnd_open(s);
  sctp_tx_sweep(c);
  if (!(open | ((s->nrtx != 0) & s->fast_now))) {
    return 0;
  }
  return s->nrtx ? sctp_rtx_first(s) : sctp_pick_new(c);
}

/* The first transmission, and one RTT measurement at a time. */
static void sctp_first_tx(sctp_call* c, sctp_txent* e) {
  sctp*        s = c->s;
  sctp_stream* t = sctp_stream_find(s, e->sid);
  (void)sctp_tx_number(s, t);
  sctp_sched_sent(s, t, e->fl, sctp_wire(s, e));
  if (!s->rtt_at) {
    s->rtt_at  = c->now;
    s->rtt_tsn = e->tsn;
  }
  s->probe = 0;
}

/* 6.3.1 C5 (Karn), 6.3.2: T3 restarts with the earliest chunk. */
static void sctp_again_tx(sctp* s, const sctp_txent* e) {
  if (sctp_tsn_le(e->tsn, s->rtt_tsn)) {
    s->rtt_at = 0;
  }
  if (e == sctp_tx_at(s, s->tx_una)) {
    s->t3_again = 1;
  }
}

/* RFC 9260 3.3.1. */
static u8* sctp_write_dhdr(sctp_call* c, const sctp_txent* e) {
  u8* p = sctp_add(c, SCTP_C_DATA, e->fl, 12u + e->len);
  be_put_be32(p, e->tsn);
  be_put_be16(p + 4, e->sid);
  be_put_be16(p + 6, (u16)e->mid);
  be_put_be32(p + 8, e->ppid);
  return p + 12;
}

/* RFC 8260 2.1. */
static u8* sctp_write_ihdr(sctp_call* c, const sctp_txent* e) {
  u8* p = sctp_add(c, SCTP_C_IDATA, e->fl, 16u + e->len);
  be_put_be32(p, e->tsn);
  be_put_be16(p + 4, e->sid);
  be_put_be32(p + 8, e->mid);
  be_put_be32(p + 12, e->fl & SCTP_F_BEGIN ? e->ppid : e->fsn);
  return p + 16;
}

static void sctp_write_data(sctp_call* c, const sctp_txent* e) {
  u8* p = c->s->idata ? sctp_write_ihdr(c, e) : sctp_write_dhdr(c, e);
  sctp_tx_get(c->s, e, p);
}

static int sctp_emit(sctp_call* c, sctp_txent* e) {
  sctp* s = c->s;
  if (c->n + sctp_wire(s, e) > c->cap) {
    return 0;
  }
  if (e->st == SCTP_TX_QUEUED) {
    sctp_first_tx(c, e);
  } else {
    sctp_again_tx(s, e);
  }
  e->nsent++;
  sctp_tx_state(s, e, SCTP_TX_FLIGHT);
  s->rwnd -= (u32)u64_min(s->rwnd, e->len);
  s->last_tx = c->now;
  sctp_write_data(c, e);
  return 1;
}

/* DATA into the packet as long as it fits. */
static void sctp_fill(sctp_call* c) {
  sctp_txent* e = sctp_pick(c);
  while (e && sctp_emit(c, e)) {
    e = sctp_pick(c);
  }
}

/* What rides in front of DATA: 6.1, RFC 3758 3.5 F2. */
static void sctp_bundle(sctp_call* c) {
  if (c->s->fwd_due) {
    sctp_add_fwd(c);
  }
  if (c->s->sack != SCTP_SACK_NONE) {
    sctp_add_sack(c);
  }
}

/* 6.1 rule D, and one packet in flight after a timeout (7.2.3). */
static int sctp_burst(const sctp* s) {
  return s->after_to ? s->flight == 0 : SCTP_MAX_BURST;
}

/* What was sent for the first time in a large packet tells whether the path
 * still carries those (RFC 8899 4.3). */
static void sctp_note_big(sctp_call* c, u32 from) {
  for (u32 i = from; c->n > SCTP_MTU && i != c->s->tx_nxt; i++) {
    sctp_tx_at(c->s, i)->big = 1;
  }
}

/* One packet: with retransmissions, not larger than any path takes. */
static void sctp_send_packet(sctp_call* c) {
  u32 from = c->s->tx_nxt;
  c->cap   = c->s->nrtx ? SCTP_MTU : c->s->plpmtu;
  sctp_bundle(c);
  sctp_fill(c);
  sctp_note_big(c, from);
  c->s->fast_now = 0;
  sctp_flush(c);
}

static void sctp_send_data(sctp_call* c) {
  int left = sctp_burst(c->s);
  while (left-- > 0 && sctp_pick(c)) {
    sctp_send_packet(c);
  }
}

static void sctp_output_data(sctp_call* c) {
  sctp_pm_look(c->s);
  sctp_cc_idle(c);
  sctp_tx_sweep(c);
  sctp_fwd_advance(c);
  sctp_send_data(c);
  c->s->fast_now = 0;
  sctp_fwd_advance(c); /* sending may have found expired messages */
  if (c->s->fwd_due) {
    sctp_add_fwd(c);
  }
  sctp_tx_free_to(c->s, c->s->tx_cum);
  sctp_t3_update(c);
}

void sctp_output(sctp_call* c) {
  if (sctp_in(c->s, SCTP_IN_SENDS)) {
    sctp_output_data(c);
  }
  if (c->s->sack == SCTP_SACK_NOW) {
    sctp_add_sack(c);
  }
}
