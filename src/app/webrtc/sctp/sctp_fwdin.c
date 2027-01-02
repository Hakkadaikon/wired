#include "app/webrtc/sctp/sctp_impl.h"

/* FORWARD TSN and I-FORWARD-TSN in: RFC 3758 3.6, RFC 8260 2.3.1. */

/* An entry of the list. */
typedef struct {
  u16 sid;
  u8  un; /* SCTP_F_UNORD for unordered messages, else 0 */
  u32 mid;
} sctp_skip;

static int sctp_skip_hits_part(
    const sctp* s, const sctp_stream* t, const sctp_skip* k) {
  return t->part_un == k->un && sctp_mid_cmp(s, t->part_mid, k->mid) <= 0;
}

static void sctp_skip_part(sctp_call* c, const sctp_skip* k) {
  sctp_stream* t = sctp_stream_find(c->s, k->sid);
  if (t && sctp_skip_hits_part(c->s, t, k)) {
    sctp_part_gone(c, t);
  }
}

/* What waited for messages up to mid goes up now. That may end the
 * association, and then the stream is gone. */
static void sctp_skip_to(sctp_call* c, u16 sid, u32 mid) {
  sctp_stream* t;
  sctp_rxq_drain_to(c, sid, mid);
  t = sctp_stream_find(c->s, sid);
  if (t) {
    t->in = mid + 1;
  }
}

static void sctp_skip_ordered(sctp_call* c, u16 sid, u32 mid) {
  sctp_stream* t = sctp_stream_get(c->s, sid);
  if (t && sctp_mid_cmp(c->s, t->in, mid) <= 0) {
    t->fl |= SCTP_ST_IN;
    sctp_skip_to(c, sid, mid);
  }
}

static void sctp_skip_in(sctp_call* c, const sctp_skip* k) {
  sctp_skip_part(c, k);
  if (!k->un) {
    sctp_skip_ordered(c, k->sid, k->mid);
  }
  if (c->s->idata) {
    sctp_rxq_purge_mid(c->s, k->sid, k->un, k->mid);
  }
  sctp_rxq_drain(c, k->sid);
}

static sctp_skip sctp_skip_read(const sctp* s, const u8* p) {
  return s->idata
             ? (sctp_skip){.sid = be_get_be16(p), .un = (u8)((p[3] & 1) * SCTP_F_UNORD), .mid = be_get_be32(p + 4)}
             : (sctp_skip){.sid = be_get_be16(p), .mid = be_get_be16(p + 2)};
}

static void sctp_skip_known(sctp_call* c, const sctp_skip* k) {
  if (sctp_in(c->s, SCTP_IN_TAKES) && k->sid < c->s->in_streams) {
    sctp_skip_in(c, k);
  }
}

static void sctp_skip_list(sctp_call* c, wired_span list) {
  usz w = c->s->idata ? 8 : 4;
  for (usz i = 0; i + w <= list.n; i += w) {
    const sctp_skip k = sctp_skip_read(c->s, list.p + i);
    sctp_skip_known(c, &k);
  }
}

/* With I-DATA the list alone says what is gone. */
static void sctp_take_fwd(sctp_call* c, const sctp_chunk* k, u32 tsn) {
  sctp_rx_skip_to(c->s, tsn);
  if (!c->s->idata) {
    sctp_part_skip(c, tsn);
    sctp_rxq_purge(c->s, tsn);
  }
  sctp_skip_list(c, bytes_sub(k->body, 4, k->body.n));
}

/* Each entry walks the streams and what is held. */
static int sctp_fwd_budget(sctp_call* c, const sctp_chunk* k) {
  sctp* s = c->s;
  return sctp_quota_take(
      &s->fwd_used, c->now, (u32)(k->body.n / 4 * (s->rx_n + s->nstrm)),
      SCTP_FWD_BURST);
}

/* A TSN past the cumulative one. Over the budget it is left alone: the SACK
 * then shows the old one, and RFC 3758 3.5 C3 has the peer send the chunk
 * again, as when it was lost. */
static int sctp_new_fwd(sctp_call* c, const sctp_chunk* k, u32 tsn) {
  if (tsn - c->s->rx_cum > SCTP_FWD_MAX) {
    return sctp_violation(c);
  }
  if (sctp_fwd_budget(c, k)) {
    sctp_take_fwd(c, k, tsn);
  } else {
    c->s->sack = SCTP_SACK_NOW;
  }
  return 1;
}

static int sctp_fwd_in(sctp_call* c, const sctp_chunk* k) {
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

/* RFC 8260 2.3.1: one with DATA, the other with I-DATA. */
int sctp_on_fwd(sctp_call* c, const sctp_chunk* k) {
  return c->s->idata ? sctp_violation(c) : sctp_fwd_in(c, k);
}

int sctp_on_ifwd(sctp_call* c, const sctp_chunk* k) {
  return c->s->idata ? sctp_fwd_in(c, k) : sctp_violation(c);
}
