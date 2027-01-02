#include "app/webrtc/sctp/sctp_impl.h"

/* Partial delivery (RFC 9260 6.9): a message in pieces, one per stream at a
 * time. */

int sctp_parted(const sctp_stream* t) { return t && (t->fl & SCTP_ST_PART); }

/* The next chunk of t's message, as the queue sorts it. */
static sctp_rxent sctp_part_key(const sctp_stream* t) {
  return (sctp_rxent){
      .tsn = t->part_next,
      .mid = t->part_mid,
      .fsn = t->part_next,
      .sid = t->sid,
      .fl  = t->part_un};
}

/* What counts the chunks of a message. */
static u32 sctp_part_num(const sctp* s, const sctp_rxent* e) {
  return s->idata ? e->fsn : e->tsn;
}

/* The next n bytes of t's message are in rx_msg. */
static void sctp_part_say(sctp_call* c, sctp_stream* t, usz n, int state) {
  u32 off = t->part_n;
  t->part_n += (u32)n;
  c->io->on_part(
      c->io->ctx, t->sid, t->part_ppid, off, wired_span_of(c->s->rx_msg, n),
      state);
}

static void sctp_part_end(sctp_call* c, sctp_stream* t, usz n) {
  u16 sid = t->sid;
  t->fl &= (u8)~SCTP_ST_PART;
  t->in += !t->part_un;
  sctp_part_say(c, t, n, SCTP_PART_END);
  sctp_rxq_drain(c, sid);
}

/* Hand over [a, b), which goes on where the pieces so far end. */
static void sctp_part_give(sctp_call* c, sctp_stream* t, usz a, usz b) {
  const sctp_rxent last = c->s->rxq[b - 1];
  usz              n    = sctp_rxq_take(c->s, a, b);
  if (last.fl & SCTP_F_END) {
    sctp_part_end(c, t, n);
  } else {
    t->part_next = sctp_part_num(c->s, &last) + 1;
    sctp_part_say(c, t, n, SCTP_PART_MORE);
  }
}

/* RFC 8841 6.1, as for a message that comes whole. */
void sctp_part_take(sctp_call* c, sctp_stream* t, usz a, usz b) {
  if (!sctp_rxq_too_big(c, t->part_n, a, b)) {
    sctp_part_give(c, t, a, b);
  }
}

int sctp_part_past(const sctp_stream* t, const sctp_rxent* e) {
  return sctp_parted(t) && e->mid == t->part_mid &&
         ((e->fl & SCTP_F_UNORD) == t->part_un) & (e->fsn < t->part_next);
}

static int sctp_part_waits(const sctp* s, const sctp_stream* t, usz i) {
  const sctp_rxent k = sctp_part_key(t);
  return sctp_rxq_is(s, i, &k) && s->rxq[i].sid == t->sid &&
         (s->rxq[i].fl & (SCTP_F_BEGIN | SCTP_F_UNORD)) == t->part_un;
}

void sctp_part_more(sctp_call* c, u16 sid) {
  sctp_stream* t = sctp_stream_find(c->s, sid);
  sctp_rxent   k;
  usz          i, a, b;
  if (!sctp_parted(t)) {
    return;
  }
  k = sctp_part_key(t);
  i = sctp_rxq_at(c->s, &k);
  if (sctp_part_waits(c->s, t, i)) {
    (void)sctp_rxq_run(c->s, i, &a, &b);
    sctp_part_take(c, t, a, b);
  }
}

void sctp_part_gone(sctp_call* c, sctp_stream* t) {
  if (sctp_parted(t)) {
    t->fl &= (u8)~SCTP_ST_PART;
    sctp_part_say(c, t, 0, SCTP_PART_GONE);
  }
}

void sctp_part_skip(sctp_call* c, u32 tsn) {
  for (usz i = 0; i < c->s->nstrm; i++) {
    if (sctp_tsn_le(c->s->strm[i].part_next, tsn)) {
      sctp_part_gone(c, &c->s->strm[i]);
    }
  }
}
