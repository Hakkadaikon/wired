#include "app/webrtc/sctp/sctp_impl.h"

/* DATA in (RFC 9260 6.2), SACK out (3.3.4, 6.2, 6.7). */

static void sctp_dup(sctp* s, u32 tsn) {
  if (s->ndup < sizeof s->dup / sizeof s->dup[0]) {
    s->dup[s->ndup++] = tsn;
  }
  s->sack = SCTP_SACK_NOW;
}

/* 6.2: behind a closed window only what is missing gets in. */
static int sctp_in_window(const sctp* s, u32 tsn) {
  return sctp_tsn_le(tsn, s->rx_adv ? s->rx_cum + SCTP_RX_TSNS : s->rx_hi);
}

/* 6.5: acknowledged, reported, dropped. A stream we have no room to track
 * is refused the same way. */
static void sctp_bad_stream(sctp_call* c, const sctp_rxent* e) {
  u8 info[4] = {(u8)(e->sid >> 8), (u8)e->sid, 0, 0};
  sctp_rx_mark(c->s, e->tsn);
  sctp_add_error(c, SCTP_E_STREAM, wired_span_of(info, sizeof info));
  c->s->sack = SCTP_SACK_NOW;
}

static int sctp_stream_tracked(sctp* s, u16 sid) {
  sctp_stream* t = sctp_stream_get(s, sid);
  if (t) {
    t->fl |= SCTP_ST_IN;
  }
  return t != 0;
}

static int sctp_stream_ok(sctp* s, const sctp_rxent* e) {
  return e->sid < s->in_streams &&
         ((e->fl & SCTP_F_UNORD) || sctp_stream_tracked(s, e->sid));
}

static void sctp_take_data(sctp_call* c, const sctp_rxent* e, wired_span data) {
  sctp* s = c->s;
  if (!sctp_stream_ok(s, e)) {
    sctp_bad_stream(c, e);
  } else if (!sctp_rxq_put(s, e, data)) {
    s->sack = SCTP_SACK_NOW; /* no room even without what came later */
  } else {
    sctp_rx_mark(s, e->tsn);
    sctp_rxq_deliver(c, e->tsn);
  }
}

static void sctp_new_data(sctp_call* c, const sctp_rxent* e, wired_span data) {
  if (!sctp_in_window(c->s, e->tsn)) {
    c->s->sack = SCTP_SACK_NOW;
  } else if (sctp_rx_has(c->s, e->tsn)) {
    sctp_dup(c->s, e->tsn);
  } else {
    sctp_take_data(c, e, data);
  }
}

int sctp_on_data(sctp_call* c, const sctp_chunk* k) {
  const u8*  p    = k->body.p;
  wired_span data = bytes_sub(k->body, 12, k->body.n);
  sctp_rxent e    = {
      .tsn  = be_get_be32(p),
      .sid  = be_get_be16(p + 4),
      .ssn  = be_get_be16(p + 6),
      .ppid = be_get_be32(p + 8),
      .len  = (u16)data.n,
      .fl   = k->flags,
  };
  if (!data.n) {
    sctp_fail(c, SCTP_E_NO_DATA, wired_span_of(p, 4), SCTP_DOWN_ERROR);
    return 0;
  }
  c->data = 1;
  if (k->flags & SCTP_F_NOW) {
    c->s->sack = SCTP_SACK_NOW;
  }
  sctp_new_data(c, &e, data);
  return 1;
}
