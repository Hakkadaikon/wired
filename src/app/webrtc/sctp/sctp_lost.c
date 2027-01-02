#include "app/webrtc/sctp/sctp_impl.h"

/* Loss found by SACK: RFC 9260 7.2.4. */

u32 sctp_gap_lo(const sctp_ack* a, usz i) {
  return a->cum + be_get_be16(a->gap + 4 * i);
}

u32 sctp_gap_hi(const sctp_ack* a, usz i) {
  return a->cum + be_get_be16(a->gap + 4 * i + 2);
}

u32 sctp_ack_highest(const sctp_ack* a) {
  return a->ngap ? sctp_gap_hi(a, a->ngap - 1) : a->cum;
}

int sctp_sent_to(sctp* s, u32 i, u32 tsn) {
  return i != s->tx_nxt && sctp_tsn_le(sctp_tx_at(s, i)->tsn, tsn);
}

/* 7.2.4: one more report that e is missing; 1 at the third. */
static int sctp_missed(sctp_txent* e) {
  if (e->st != SCTP_TX_FLIGHT || e->fast) {
    return 0;
  }
  return ++e->miss >= 3;
}

/* HTNA, or every gap when recovery made progress. */
static u32 sctp_miss_limit(const sctp* s, const sctp_ack* a) {
  return s->recovery && a->advanced ? sctp_ack_highest(a) : a->htna;
}

/* Mark what is missing three times; returns how many. */
static u32 sctp_find_lost(sctp* s, const sctp_ack* a) {
  u32 lost = 0, limit = sctp_miss_limit(s, a);
  for (u32 i = s->tx_una; sctp_sent_to(s, i, limit); i++) {
    sctp_txent* e = sctp_tx_at(s, i);
    if (sctp_missed(e)) {
      sctp_tx_mark_rtx(s, e);
      e->fast = 1;
      lost++;
    }
  }
  return lost;
}

static void sctp_enter_recovery(sctp* s) {
  sctp_cc_loss(s);
  s->recovery      = 1;
  s->recovery_exit = s->tx_tsn - 1;
  s->fast_now      = 1;
}

void sctp_recover(sctp_call* c, const sctp_ack* a) {
  sctp* s = c->s;
  s->recovery &= sctp_tsn_lt(a->cum, s->recovery_exit);
  if (sctp_find_lost(s, a) && !s->recovery) {
    sctp_enter_recovery(s);
  }
}
