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

/* No TSN past rx_cum is marked up to tsn any more. */
static void sctp_rx_clear_to(sctp* s, u32 tsn) {
  if (!sctp_tsn_lt(tsn, s->rx_hi)) {
    bytes_memset(s->rx_map, 0, sizeof s->rx_map);
    return;
  }
  for (u32 t = s->rx_cum; t != tsn; t++) {
    sctp_rx_unmark(s, t + 1);
  }
}

/* FORWARD TSN: everything up to tsn counts as received. */
void sctp_rx_skip_to(sctp* s, u32 tsn) {
  sctp_rx_clear_to(s, tsn);
  s->rx_cum = tsn;
  if (sctp_tsn_lt(s->rx_hi, tsn)) {
    s->rx_hi = tsn;
  }
  sctp_rx_slide(s);
}

int sctp_rx_gap(const sctp* s) { return sctp_tsn_lt(s->rx_cum, s->rx_hi); }
