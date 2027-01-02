#include "app/webrtc/sctp/sctp_impl.h"

/* SACK in: RFC 9260 6.2.1, 6.3.1, 7.2.4. */

/* Ascending blocks past cum, each of at least one TSN. */
static int sctp_gaps_ok(const sctp_ack* a) {
  u32 prev = a->cum;
  for (usz i = 0; i < a->ngap; i++) {
    u32 lo = sctp_gap_lo(a, i), hi = sctp_gap_hi(a, i);
    if (sctp_tsn_le(lo, prev) | sctp_tsn_lt(hi, lo)) {
      return 0;
    }
    prev = hi;
  }
  return 1;
}

/* Called with ascending tsn. */
static int sctp_gap_has(const sctp_ack* a, usz i, u32 tsn) {
  return i < a->ngap && sctp_tsn_le(sctp_gap_lo(a, i), tsn);
}

static int sctp_covered(sctp_ack* a, u32 tsn) {
  usz i = a->at;
  while (i < a->ngap && sctp_tsn_lt(sctp_gap_hi(a, i), tsn)) {
    i++;
  }
  a->at = i;
  return sctp_gap_has(a, i, tsn);
}

static void sctp_rtt_ack(sctp_call* c, const sctp_txent* e) {
  sctp* s = c->s;
  if (s->rtt_at && e->tsn == s->rtt_tsn) {
    sctp_rtt_sample(s, c->now - s->rtt_at);
    s->rtt_at = 0;
  }
}

static int sctp_unacked(const sctp_txent* e) {
  return e->st == SCTP_TX_FLIGHT || e->st == SCTP_TX_RTX;
}

static void sctp_ack_one(sctp_call* c, sctp_ack* a, sctp_txent* e) {
  if (!sctp_unacked(e)) {
    return;
  }
  a->bytes += sctp_wire(c->s, e);
  a->htna = e->tsn;
  a->fresh |= !e->back;
  c->s->pm_big = e->big ? 0 : c->s->pm_big; /* RFC 8899 4.3 */
  sctp_rtt_ack(c, e);
  sctp_tx_state(c->s, e, SCTP_TX_ACKED);
}

static void sctp_ack_cumulative(sctp_call* c, sctp_ack* a) {
  sctp* s = c->s;
  for (u32 i = s->tx_una; sctp_sent_to(s, i, a->cum); i++) {
    sctp_ack_one(c, a, sctp_tx_at(s, i));
  }
  a->advanced = a->cum != s->tx_cum;
  s->t3_again |= a->advanced;
  s->tx_cum = a->cum;
  sctp_tx_free_to(s, a->cum);
  if (sctp_tsn_le(s->rtt_tsn, a->cum)) {
    s->rtt_at = 0;
  }
}

/* One chunk past the cumulative point; an acknowledgment taken back
 * counts as a first miss (6.2.1 D iii). */
static void sctp_ack_gap(sctp_call* c, sctp_ack* a, sctp_txent* e) {
  if (sctp_covered(a, e->tsn)) {
    sctp_ack_one(c, a, e);
  } else if (e->st == SCTP_TX_ACKED) {
    sctp_tx_state(c->s, e, SCTP_TX_FLIGHT);
    e->miss = 1;
    e->back = 1;
  }
}

static void sctp_ack_gaps(sctp_call* c, sctp_ack* a) {
  sctp* s = c->s;
  for (u32 i = s->tx_una; i != s->tx_nxt; i++) {
    sctp_ack_gap(c, a, sctp_tx_at(s, i));
  }
}

static void sctp_take_sack(sctp_call* c, sctp_ack* a) {
  sctp* s      = c->s;
  u32   before = s->flight;
  sctp_ack_cumulative(c, a);
  sctp_ack_gaps(c, a);
  sctp_ack_progress(s, a, before);
  sctp_recover(c, a);
  sctp_take_window(s, a);
  sctp_tx_sweep(c);
  sctp_fwd_again(c);
}

static int sctp_read_sack(sctp_call* c, const sctp_chunk* k, sctp_ack* a) {
  const u8* p = k->body.p;
  usz       n = be_get_be16(p + 8) + (usz)be_get_be16(p + 10);
  a->cum      = be_get_be32(p);
  a->rwnd     = be_get_be32(p + 4);
  a->ngap     = be_get_be16(p + 8);
  a->gap      = p + 12;
  a->htna     = a->cum;
  return 12 + 4 * n <= k->body.n && !sctp_tsn_lt(a->cum, c->s->tx_cum) &&
         sctp_gaps_ok(a);
}

static void sctp_one_sack(sctp_call* c, const sctp_chunk* k) {
  sctp_ack a = {0};
  if (sctp_read_sack(c, k, &a) && !sctp_ack_forged(c, &a)) {
    sctp_take_sack(c, &a);
  }
}

/* Each is a walk over all that is in flight, and says all there is to say
 * (6.2): a second one in the same packet is passed over. */
int sctp_on_sack(sctp_call* c, const sctp_chunk* k) {
  if (!c->acked) {
    c->acked = 1;
    sctp_one_sack(c, k);
  }
  return 1;
}

/* SHUTDOWN has no gap blocks: that takes nothing back (3.3.8). */
int sctp_ack_cum(sctp_call* c, u32 cum) {
  sctp_ack a      = {.cum = cum, .htna = cum};
  u32      before = c->s->flight;
  if (sctp_tsn_lt(cum, c->s->tx_cum)) {
    return 1;
  }
  if (sctp_ack_forged(c, &a)) {
    return 0;
  }
  sctp_ack_cumulative(c, &a);
  sctp_ack_progress(c->s, &a, before);
  return 1;
}
