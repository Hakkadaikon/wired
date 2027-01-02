#include "app/webrtc/sctp/sctp_impl.h"

/* Chunks held for reassembly and ordering (RFC 9260 6.6, 6.9), their bytes
 * in chained blocks, in the order of sctp_rxorder.c. */

void sctp_rxq_reset(sctp* s) {
  s->rx_n = 0;
  sctp_blk_reset(s);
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

usz sctp_rxq_size(const sctp* s, usz a, usz b) {
  usz n = 0;
  for (usz i = a; i < b; i++) {
    n += s->rxq[i].len;
  }
  return n;
}

usz sctp_rxq_take(sctp* s, usz a, usz b) {
  usz off = 0;
  for (usz i = a; i < b; i++) {
    sctp_blk_get(s, &s->rxq[i], s->rx_msg + off);
    off += s->rxq[i].len;
  }
  sctp_rxq_cut(s, a, b);
  return off;
}

/* The entry with the highest TSN, 0 when there is none. */
static usz sctp_rxq_top(const sctp* s) {
  usz top = 0;
  for (usz i = 1; i < s->rx_n; i++) {
    top = sctp_tsn_lt(s->rxq[top].tsn, s->rxq[i].tsn) ? i : top;
  }
  return top;
}

/* 6.2: when full, chunks past the window give way to lower ones; what was
 * acknowledged cumulatively never does. */
static int sctp_rxq_evict(sctp* s, u32 tsn) {
  usz i = sctp_rxq_top(s);
  if (i == s->rx_n || !sctp_tsn_lt(tsn, s->rxq[i].tsn)) {
    return 0;
  }
  sctp_rx_revoke(s, s->rxq[i].tsn);
  sctp_rxq_cut(s, i, i + 1);
  return 1;
}

static int sctp_rxq_yields(sctp_call* c, u32 tsn) {
  sctp* s = c->s;
  return sctp_quota_take(&s->evict_used, c->now, 1, SCTP_EVICT_BURST) &&
         sctp_rxq_evict(s, tsn);
}

static int sctp_rxq_room(sctp_call* c, u32 tsn, u16 need) {
  while (c->s->rx_nfree < need) {
    if (!sctp_rxq_yields(c, tsn)) {
      return 0;
    }
  }
  return 1;
}

int sctp_rxq_put(sctp_call* c, const sctp_rxent* e, wired_span data) {
  sctp* s = c->s;
  usz   at;
  if (!sctp_rxq_room(c, e->tsn, sctp_blocks(data.n))) {
    return 0;
  }
  at = sctp_rxq_at(s, e);
  for (usz i = s->rx_n; i > at; i--) {
    s->rxq[i] = s->rxq[i - 1];
  }
  s->rxq[at]     = *e;
  s->rxq[at].blk = sctp_blk_put(s, data);
  s->rx_n++;
  return 1;
}
