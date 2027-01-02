#include "app/webrtc/sctp/sctp_impl.h"

/* Partial reliability, the sender: RFC 3758 3.5, RFC 8260 2.3.1. */

static int sctp_adv_stops(const sctp* s, const sctp_txent* e) {
  return e->st != SCTP_TX_ABANDONED && sctp_tsn_lt(s->tx_adv, e->tsn);
}

static void sctp_adv_over(sctp* s, const sctp_txent* e) {
  if (e->st == SCTP_TX_ABANDONED && e->tsn == s->tx_adv + 1) {
    s->tx_adv++;
    s->fwd_due = 1;
  }
}

/* C1, C2: move Advanced.Peer.Ack.Point over abandoned chunks. */
static void sctp_adv_walk(sctp* s) {
  u32 i = s->tx_una;
  while (i != s->tx_nxt && !sctp_adv_stops(s, sctp_tx_at(s, i))) {
    sctp_adv_over(s, sctp_tx_at(s, i++));
  }
}

void sctp_fwd_advance(sctp_call* c) {
  sctp* s = c->s;
  if (sctp_tsn_le(s->tx_adv, s->tx_cum)) {
    s->tx_adv  = s->tx_cum;
    s->fwd_due = 0;
  }
  sctp_adv_walk(s);
}

/* The stream list under construction. An entry of w bytes names a stream
 * and its highest skipped message: 2 and 2 bytes, or with I-DATA (RFC 8260
 * 2.3.1) 2, the U bit in 2 more, and 4. */
typedef struct {
  u8* p;
  usz n;
  usz max;
  usz w;
} sctp_skips;

static u32 sctp_skip_key(const sctp* s, const sctp_txent* e) {
  return s->idata ? (u32)e->sid << 16 | (e->fl & SCTP_F_UNORD) / SCTP_F_UNORD
                  : e->sid;
}

static u32 sctp_skip_at(const sctp_skips* k, usz i) {
  const u8* p = k->p + k->w * i;
  return k->w == 4 ? be_get_be16(p) : be_get_be32(p);
}

static usz sctp_skip_row(const sctp_skips* k, u32 key) {
  usz i = 0;
  while (i < k->n && sctp_skip_at(k, i) != key) {
    i++;
  }
  return i;
}

static void sctp_skip_put(const sctp_skips* k, usz i, u32 key, u32 mid) {
  u8* p = k->p + k->w * i;
  if (k->w == 4) {
    be_put_be16(p, (u16)key);
    be_put_be16(p + 2, (u16)mid);
  } else {
    be_put_be32(p, key);
    be_put_be32(p + 4, mid);
  }
}

/* C4: the highest skipped number, once per stream. */
static int sctp_skip_add(const sctp* s, sctp_skips* k, const sctp_txent* e) {
  u32 key = sctp_skip_key(s, e);
  usz i   = sctp_skip_row(k, key);
  if (i == k->max) {
    return 0;
  }
  sctp_skip_put(k, i, key, e->mid);
  k->n = u64_max(k->n, i + 1);
  return 1;
}

static int sctp_skip_listed(const sctp* s, const sctp_txent* e) {
  return e->st == SCTP_TX_ABANDONED && (s->idata || !(e->fl & SCTP_F_UNORD));
}

/* List the streams up to tx_adv, lowering it when they do not fit. */
static int sctp_skip_one(sctp* s, sctp_skips* k, const sctp_txent* e) {
  if (!sctp_skip_listed(s, e) || sctp_skip_add(s, k, e)) {
    return 1;
  }
  s->tx_adv = e->tsn - 1;
  return 0;
}

static void sctp_skip_all(sctp* s, sctp_skips* k) {
  u32 i = s->tx_una;
  while (sctp_sent_to(s, i, s->tx_adv) &&
         sctp_skip_one(s, k, sctp_tx_at(s, i))) {
    i++;
  }
}

static usz sctp_skip_width(const sctp* s) { return s->idata ? 8 : 4; }

static void sctp_fwd_write(sctp_call* c, usz max) {
  sctp*      s = c->s;
  u8         b[SCTP_PKT_MAX];
  sctp_skips k = {b + 4, 0, max, sctp_skip_width(s)};
  usz        n;
  sctp_skip_all(s, &k);
  be_put_be32(b, s->tx_adv);
  n = 4 + k.w * k.n;
  bytes_memcpy(
      sctp_add(c, s->idata ? SCTP_C_IFWD_TSN : SCTP_C_FWD_TSN, 0, n), b, n);
  s->fwd_due = 0;
  s->fwd_at  = c->now;
}

void sctp_add_fwd(sctp_call* c) {
  usz w    = sctp_skip_width(c->s);
  usz used = c->n + SCTP_SACK_ROOM + 8;
  if (used + w <= c->cap) { /* else still due */
    sctp_fwd_write(c, (c->cap - used) / w);
  }
}
