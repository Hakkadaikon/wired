#include "app/webrtc/sctp/sctp_impl.h"

/* Received TSNs past rx_cum: one bit each in a ring, for the gap blocks
 * and duplicates. All callers keep tsn within SCTP_RX_TSNS of rx_cum. */

static u64* sctp_rx_word(sctp* s, u32 tsn) {
  return &s->rx_map[tsn % SCTP_RX_TSNS / 64];
}

static u64 sctp_rx_bit(u32 tsn) { return 1ull << (tsn % 64); }

int sctp_rx_has(const sctp* s, u32 tsn) {
  return sctp_tsn_le(tsn, s->rx_cum) ||
         (*sctp_rx_word((sctp*)s, tsn) & sctp_rx_bit(tsn)) != 0;
}

static void sctp_rx_unmark(sctp* s, u32 tsn) {
  *sctp_rx_word(s, tsn) &= ~sctp_rx_bit(tsn);
}

/* tsn was acknowledged in a gap block but is dropped after all (6.2). */
void sctp_rx_revoke(sctp* s, u32 tsn) {
  sctp_rx_unmark(s, tsn);
  while (!sctp_rx_has(s, s->rx_hi)) {
    s->rx_hi--;
  }
}

static int sctp_rx_next_in(const sctp* s) {
  return sctp_tsn_lt(s->rx_cum, s->rx_hi) && sctp_rx_has(s, s->rx_cum + 1);
}

/* Advance over what is already here. */
static void sctp_rx_slide(sctp* s) {
  while (sctp_rx_next_in(s)) {
    s->rx_cum++;
    sctp_rx_unmark(s, s->rx_cum);
  }
}

void sctp_rx_mark(sctp* s, u32 tsn) {
  *sctp_rx_word(s, tsn) |= sctp_rx_bit(tsn);
  if (sctp_tsn_lt(s->rx_hi, tsn)) {
    s->rx_hi = tsn;
  }
  sctp_rx_slide(s);
}

/* FORWARD TSN: everything up to tsn counts as received. */
void sctp_rx_skip_to(sctp* s, u32 tsn) {
  u64 n = u64_min(tsn - s->rx_cum, SCTP_RX_TSNS);
  for (u32 i = 1; i <= n; i++) {
    sctp_rx_unmark(s, s->rx_cum + i);
  }
  s->rx_cum = tsn;
  if (sctp_tsn_lt(s->rx_hi, tsn)) {
    s->rx_hi = tsn;
  }
  sctp_rx_slide(s);
}

int sctp_rx_gap(const sctp* s) { return sctp_tsn_lt(s->rx_cum, s->rx_hi); }
