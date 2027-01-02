#include "app/webrtc/sctp/sctp_impl.h"

/* DATA and I-DATA in: RFC 9260 6.2, RFC 8260 2.2.3. */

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

int sctp_violation(sctp_call* c) {
  sctp_fail(c, SCTP_E_PROTOCOL, wired_span_of(0, 0), SCTP_DOWN_ERROR);
  return 0;
}

/* I-DATA with the numbers of a chunk that is held or was handed over
 * (RFC 8260 2.1). */
static int sctp_rx_clash(const sctp* s, const sctp_rxent* e) {
  return s->idata && (sctp_rxq_is(s, sctp_rxq_at(s, e), e) ||
                      sctp_part_past(sctp_stream_find(s, e->sid), e));
}

/* I-DATA: the turn of its message has passed. The sender gave it up with
 * this chunk on its way (RFC 8260 2.3.1). */
static int sctp_rx_past(
    const sctp* s, const sctp_stream* t, const sctp_rxent* e) {
  return sctp_mid_cmp(s, e->mid, t->in) < 0 && !sctp_deferred(s, t, e);
}

static int sctp_rx_late(const sctp* s, const sctp_rxent* e) {
  return s->idata && !(e->fl & SCTP_F_UNORD) &&
         sctp_rx_past(s, sctp_stream_find(s, e->sid), e);
}

static void sctp_store(sctp_call* c, const sctp_rxent* e, wired_span data) {
  sctp* s = c->s;
  if (sctp_rx_clash(s, e)) {
    (void)sctp_violation(c);
  } else if (!sctp_rxq_put(c, e, data)) {
    s->sack = SCTP_SACK_NOW; /* no room even without what came later */
  } else {
    sctp_rx_mark(s, e->tsn);
    sctp_rxq_deliver(c, e);
  }
}

static void sctp_take_data(sctp_call* c, const sctp_rxent* e, wired_span data) {
  if (!sctp_stream_ok(c->s, e)) {
    sctp_bad_stream(c, e);
  } else if (sctp_rx_late(c->s, e)) {
    sctp_rx_mark(c->s, e->tsn);
  } else {
    sctp_store(c, e, data);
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

/* DATA and I-DATA alike, from here on. */
static int sctp_data_in(sctp_call* c, sctp_rxent* e, wired_span data) {
  u8 tsn[4];
  if (!data.n) {
    be_put_be32(tsn, e->tsn);
    sctp_fail(c, SCTP_E_NO_DATA, wired_span_of(tsn, 4), SCTP_DOWN_ERROR);
    return 0;
  }
  e->len  = (u16)data.n;
  c->data = 1;
  if (e->fl & SCTP_F_NOW) {
    c->s->sack = SCTP_SACK_NOW;
  }
  sctp_new_data(c, e, data);
  return 1;
}

/* RFC 8260 2.2.3: one kind of chunk per association. */
int sctp_on_data(sctp_call* c, const sctp_chunk* k) {
  const u8*  p = k->body.p;
  sctp_rxent e = {
      .tsn  = be_get_be32(p),
      .sid  = be_get_be16(p + 4),
      .mid  = be_get_be16(p + 6),
      .ppid = be_get_be32(p + 8),
      .fl   = k->flags,
  };
  return c->s->idata ? sctp_violation(c)
                     : sctp_data_in(c, &e, bytes_sub(k->body, 12, k->body.n));
}

/* The last word is the PPID in the first chunk, whose FSN is 0, and the FSN
 * in the others, where it cannot be (RFC 8260 2.1). Each chunk before it has
 * a byte at least, so a message we take does not get past SCTP_MSG_MAX. */
static int sctp_last_word(sctp_rxent* e, u32 word) {
  if (e->fl & SCTP_F_BEGIN) {
    e->ppid = word;
    return 1;
  }
  e->fsn = word;
  return word - 1 < SCTP_MSG_MAX - 1;
}

int sctp_on_idata(sctp_call* c, const sctp_chunk* k) {
  const u8*  p = k->body.p;
  sctp_rxent e = {
      .tsn = be_get_be32(p),
      .sid = be_get_be16(p + 4),
      .mid = be_get_be32(p + 8),
      .fl  = k->flags,
  };
  return sctp_last_word(&e, be_get_be32(p + 12)) && c->s->idata
             ? sctp_data_in(c, &e, bytes_sub(k->body, 16, k->body.n))
             : sctp_violation(c);
}
