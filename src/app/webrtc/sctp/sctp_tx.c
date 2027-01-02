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

/* First chunk never sent; dead and expired ones are passed. */
static int sctp_new_passed(sctp_call* c) {
  sctp* s = c->s;
  if (sctp_tx_at(s, s->tx_nxt)->st == SCTP_TX_DEAD) {
    s->tx_nxt++;
    return 1;
  }
  if (sctp_tx_expired(c, sctp_tx_at(s, s->tx_nxt))) {
    sctp_tx_abandon(s, s->tx_nxt);
    return 1;
  }
  return 0;
}

static sctp_txent* sctp_new_first(sctp_call* c) {
  sctp* s = c->s;
  while (s->tx_nxt != s->tx_end) {
    if (!sctp_new_passed(c)) {
      return sctp_tx_at(s, s->tx_nxt);
    }
  }
  return 0;
}

/* 6.1 rule A: whole chunks or nothing, which also avoids silly windows. */
static int sctp_rwnd_open(const sctp* s, const sctp_txent* e) {
  return s->rwnd >= e->len || s->probe;
}

static sctp_txent* sctp_pick_new(sctp_call* c) {
  sctp_txent* e = sctp_new_first(c);
  return e && sctp_rwnd_open(c->s, e) ? e : 0;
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

static u16 sctp_take_ssn(sctp_stream* t, u8 fl) {
  if (fl & SCTP_F_UNORD) {
    return 0;
  }
  t->out = (u16)(t->out + (fl & SCTP_F_BEGIN) / SCTP_F_BEGIN);
  return (u16)(t->out - 1);
}

/* TSN and SSN for the chunk at tx_nxt, which moves on. */
void sctp_tx_number(sctp* s, sctp_txent* e) {
  sctp_stream* t = sctp_stream_find(s, e->sid);
  e->ssn         = sctp_take_ssn(t, e->fl);
  e->tsn         = s->tx_tsn++;
  t->pend        = t->pend - (e->fl & SCTP_F_END);
  s->tx_nxt++;
}

/* The first transmission, and one RTT measurement at a time. */
static void sctp_first_tx(sctp_call* c, sctp_txent* e) {
  sctp* s = c->s;
  sctp_tx_number(s, e);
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

static void sctp_write_data(sctp_call* c, const sctp_txent* e) {
  const sctp* s     = c->s;
  usz         off   = e->off % SCTP_TX_BYTES;
  usz         first = u64_min(e->len, SCTP_TX_BYTES - off);
  u8*         p     = sctp_add(c, SCTP_C_DATA, e->fl, 12u + e->len);
  be_put_be32(p, e->tsn);
  be_put_be16(p + 4, e->sid);
  be_put_be16(p + 6, e->ssn);
  be_put_be32(p + 8, e->ppid);
  bytes_memcpy(p + 12, s->tx_data + off, first);
  bytes_memcpy(p + 12 + first, s->tx_data, e->len - first);
}

static int sctp_emit(sctp_call* c, sctp_txent* e) {
  sctp* s = c->s;
  if (sctp_wire(e) > SCTP_MTU - c->n) {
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

static void sctp_send_data(sctp_call* c) {
  int left = sctp_burst(c->s);
  while (left-- > 0 && sctp_pick(c)) {
    sctp_bundle(c);
    sctp_fill(c);
    c->s->fast_now = 0;
    sctp_flush(c);
  }
}

static void sctp_output_data(sctp_call* c) {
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
