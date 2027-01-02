#include "app/webrtc/sctp/sctp_impl.h"

/* Partial reliability: RFC 3758 3.5 (sender), 3.6 (receiver). */

static int sctp_adv_stops(const sctp* s, const sctp_txent* e) {
  return e->st != SCTP_TX_DEAD && e->st != SCTP_TX_ABANDONED &&
         sctp_tsn_lt(s->tx_adv, e->tsn);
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

/* The stream list under construction: 4 bytes each, sid and SSN. */
typedef struct {
  u8* p;
  usz n;
  usz max;
} sctp_skips;

static usz sctp_skip_row(const sctp_skips* k, u16 sid) {
  usz i = 0;
  while (i < k->n && be_get_be16(k->p + 4 * i) != sid) {
    i++;
  }
  return i;
}

/* C4: the highest skipped SSN, once per stream. */
static int sctp_skip_add(sctp_skips* k, const sctp_txent* e) {
  usz i = sctp_skip_row(k, e->sid);
  if (i == k->max) {
    return 0;
  }
  be_put_be16(k->p + 4 * i, e->sid);
  be_put_be16(k->p + 4 * i + 2, e->ssn);
  k->n = u64_max(k->n, i + 1);
  return 1;
}

static int sctp_skip_listed(const sctp_txent* e) {
  return e->st == SCTP_TX_ABANDONED && !(e->fl & SCTP_F_UNORD);
}

/* List the streams up to tx_adv, lowering it when they do not fit. */
static int sctp_skip_one(sctp* s, sctp_skips* k, const sctp_txent* e) {
  if (!sctp_skip_listed(e) || sctp_skip_add(k, e)) {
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

void sctp_add_fwd(sctp_call* c) {
  sctp*      s = c->s;
  u8         b[SCTP_MTU];
  sctp_skips k    = {b + 4, 0, 0};
  usz        used = c->n + SCTP_SACK_ROOM + 8;
  u8*        p;
  if (used + 4 > SCTP_MTU) {
    return; /* still due */
  }
  k.max = (SCTP_MTU - used) / 4;
  sctp_skip_all(s, &k);
  be_put_be32(b, s->tx_adv);
  p = sctp_add(c, SCTP_C_FWD_TSN, 0, 4 + 4 * k.n);
  bytes_memcpy(p, b, 4 + 4 * k.n);
  s->fwd_due = 0;
  s->fwd_at  = c->now;
}

/* One skipped stream: what waited for SSNs up to ssn goes up now. */
static void sctp_skip_in(sctp_call* c, u16 sid, u16 ssn) {
  sctp_stream* t = sctp_stream_get(c->s, sid);
  if (!t || !sctp_ssn_le(t->in, ssn)) {
    return;
  }
  t->fl |= SCTP_ST_IN;
  sctp_rxq_drain_to(c, sid, ssn);
  sctp_stream_find(c->s, sid)->in = (u16)(ssn + 1);
  sctp_rxq_drain(c, sid);
}

static void sctp_take_fwd(sctp_call* c, const sctp_chunk* k, u32 tsn) {
  sctp_rx_skip_to(c->s, tsn);
  sctp_rxq_purge(c->s, tsn);
  for (usz i = 4; i + 4 <= k->body.n; i += 4) {
    u16 sid = be_get_be16(k->body.p + i);
    if (sid < c->s->in_streams) {
      sctp_skip_in(c, sid, be_get_be16(k->body.p + i + 2));
    }
  }
}

/* A TSN past the cumulative one. */
static int sctp_new_fwd(sctp_call* c, const sctp_chunk* k, u32 tsn) {
  if (tsn - c->s->rx_cum > SCTP_FWD_MAX) {
    sctp_fail(c, SCTP_E_PROTOCOL, wired_span_of(0, 0), SCTP_DOWN_ERROR);
    return 0;
  }
  sctp_take_fwd(c, k, tsn);
  return 1;
}

int sctp_on_fwd(sctp_call* c, const sctp_chunk* k) {
  u32 tsn = be_get_be32(k->body.p);
  if (!c->s->peer_fwd) {
    sctp_add_error(c, SCTP_E_CHUNK_TYPE, k->raw);
    return 1;
  }
  c->data = 1;
  if (sctp_tsn_le(tsn, c->s->rx_cum)) {
    c->s->sack = SCTP_SACK_NOW;
    return 1;
  }
  return sctp_new_fwd(c, k, tsn);
}
