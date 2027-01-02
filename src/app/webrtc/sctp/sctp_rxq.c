#include "app/webrtc/sctp/sctp_impl.h"

/* Chunks held for reassembly and ordering (RFC 9260 6.6, 6.9), sorted by
 * TSN, their bytes in chained blocks. A message is a run of consecutive
 * entries from B to E. */

void sctp_rxq_reset(sctp* s) {
  s->rx_n     = 0;
  s->rx_nfree = SCTP_RX_BLOCKS;
  s->rx_free  = 0;
  for (usz i = 0; i < SCTP_RX_BLOCKS; i++) {
    s->rx_next[i] = (u16)(i + 1);
  }
}

/* Index of the first entry at or after tsn. */
usz sctp_rxq_at(const sctp* s, u32 tsn) {
  usz i = s->rx_n;
  while (i > 0 && !sctp_tsn_lt(s->rxq[i - 1].tsn, tsn)) {
    i--;
  }
  return i;
}

/* Remove entries [a, b). */
void sctp_rxq_cut(sctp* s, usz a, usz b) {
  for (usz i = a; i < b; i++) {
    sctp_blk_free(s, &s->rxq[i]);
  }
  for (usz i = b; i < s->rx_n; i++) {
    s->rxq[a + i - b] = s->rxq[i];
  }
  s->rx_n = (u16)(s->rx_n - (b - a));
}

/* 6.2: when full, chunks past the window give way to lower ones; what was
 * acknowledged cumulatively never does. */
static int sctp_rxq_evict(sctp* s, u32 tsn) {
  usz n = s->rx_n;
  if (!n || !sctp_tsn_lt(tsn, s->rxq[n - 1].tsn)) {
    return 0;
  }
  sctp_rx_revoke(s, s->rxq[n - 1].tsn);
  sctp_rxq_cut(s, n - 1, n);
  return 1;
}

static int sctp_rxq_room(sctp* s, u32 tsn, u16 need) {
  while (s->rx_nfree < need) {
    if (!sctp_rxq_evict(s, tsn)) {
      return 0;
    }
  }
  return 1;
}

int sctp_rxq_put(sctp* s, const sctp_rxent* e, wired_span data) {
  usz at;
  if (!sctp_rxq_room(s, e->tsn, sctp_blocks(data.n))) {
    return 0;
  }
  at = sctp_rxq_at(s, e->tsn);
  for (usz i = s->rx_n; i > at; i--) {
    s->rxq[i] = s->rxq[i - 1];
  }
  s->rxq[at]     = *e;
  s->rxq[at].blk = sctp_blk_put(s, data);
  s->rx_n++;
  return 1;
}

static int sctp_same_msg(const sctp_rxent* a, const sctp_rxent* b) {
  return a->sid == b->sid && ((a->fl ^ b->fl) & SCTP_F_UNORD) == 0;
}

/* Whether entry i + 1 continues the message of entry i. */
static int sctp_same_run(const sctp_rxent* a, const sctp_rxent* b) {
  return b->tsn == a->tsn + 1 && sctp_same_msg(a, b) &&
         !((a->fl & SCTP_F_END) | (b->fl & SCTP_F_BEGIN));
}

static int sctp_rxq_joins(const sctp* s, usz i) {
  return i + 1 < s->rx_n && sctp_same_run(&s->rxq[i], &s->rxq[i + 1]);
}

/* The run [*a, *b) around entry i; returns 1 when it is a whole message. */
static usz sctp_run_first(const sctp* s, usz i) {
  while (i > 0 && sctp_rxq_joins(s, i - 1)) {
    i--;
  }
  return i;
}

static usz sctp_run_last(const sctp* s, usz i) {
  while (sctp_rxq_joins(s, i)) {
    i++;
  }
  return i;
}

int sctp_rxq_run(const sctp* s, usz i, usz* a, usz* b) {
  usz last = sctp_run_last(s, i);
  *a       = sctp_run_first(s, i);
  *b       = last + 1;
  return (s->rxq[*a].fl & SCTP_F_BEGIN) && (s->rxq[last].fl & SCTP_F_END);
}
