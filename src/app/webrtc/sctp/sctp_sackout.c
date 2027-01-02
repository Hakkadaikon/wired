#include "app/webrtc/sctp/sctp_impl.h"

/* SACK out: RFC 9260 3.3.4, 6.2, 6.7. */

/* 6.2: what the free blocks hold for sure; under one packet counts as
 * none (silly window avoidance). */
u32 sctp_rx_window(const sctp* s) {
  u32 w = s->rx_nfree * (u32)SCTP_RX_CREDIT;
  return w < SCTP_MTU ? 0 : w;
}

static int sctp_sack_urgent(const sctp* s) {
  return sctp_rx_gap(s) || !s->rx_any || s->rx_pkts >= 2;
}

/* Once per packet that carried DATA: now, or within the delay. */
void sctp_sack_due(sctp_call* c) {
  sctp* s = c->s;
  s->rx_pkts++;
  if (sctp_sack_urgent(s)) {
    s->sack = SCTP_SACK_NOW;
  }
  s->rx_any = 1;
  if (s->sack == SCTP_SACK_NONE) {
    s->sack = SCTP_SACK_LATER;
    sctp_arm(c, SCTP_TSACK, SCTP_SACK_DELAY);
  }
}

static u32 sctp_gap_end(const sctp* s, u32 tsn) {
  while (sctp_tsn_lt(tsn, s->rx_hi) && sctp_rx_has(s, tsn + 1)) {
    tsn++;
  }
  return tsn;
}

/* Next gap block after *tsn: [*a, *b]; 0 = none. */
static u32 sctp_gap_start(const sctp* s, u32 tsn) {
  while (sctp_tsn_lt(tsn, s->rx_hi) && !sctp_rx_has(s, tsn)) {
    tsn++;
  }
  return tsn;
}

static int sctp_gap_next(const sctp* s, u32* tsn, u32* a, u32* b) {
  if (sctp_tsn_le(s->rx_hi, *tsn)) {
    return 0;
  }
  *a   = sctp_gap_start(s, *tsn + 1);
  *b   = sctp_gap_end(s, *a);
  *tsn = *b;
  return 1;
}

/* At most max blocks, lowest first (6.7). */
static usz sctp_write_gaps(const sctp* s, u8* out, usz max) {
  u32 tsn = s->rx_cum, a, b;
  usz n   = 0;
  while (n < max && sctp_gap_next(s, &tsn, &a, &b)) {
    be_put_be16(out + 4 * n, (u16)(a - s->rx_cum));
    be_put_be16(out + 4 * n + 2, (u16)(b - s->rx_cum));
    n++;
  }
  return n;
}

static usz sctp_write_dups(const sctp* s, u8* out, usz max) {
  usz n = u64_min(s->ndup, max);
  for (usz i = 0; i < n; i++) {
    be_put_be32(out + 4 * i, s->dup[i]);
  }
  return n;
}

void sctp_add_sack(sctp_call* c) {
  sctp* s = c->s;
  u8    b[SCTP_PKT_MAX];
  usz   max = (c->cap - c->n - SCTP_SACK_LEN) / 4; /* SCTP_SACK_ROOM was kept */
  usz   gaps, dups;
  gaps = sctp_write_gaps(s, b + 12, max);
  dups = sctp_write_dups(s, b + 12 + 4 * gaps, max - gaps);
  be_put_be32(b, s->rx_cum);
  be_put_be32(b + 4, sctp_rx_window(s));
  be_put_be16(b + 8, (u16)gaps);
  be_put_be16(b + 10, (u16)dups);
  gaps = 12 + 4 * (gaps + dups);
  bytes_memcpy(sctp_add(c, SCTP_C_SACK, 0, gaps), b, gaps);
  s->rx_adv         = sctp_rx_window(s);
  s->sack           = SCTP_SACK_NONE;
  s->tm[SCTP_TSACK] = 0;
  s->rx_pkts        = 0;
  s->ndup           = 0;
}
