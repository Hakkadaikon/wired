#include "app/webrtc/sctp/sctp_impl.h"

/* A message goes into the queue of its stream, in chunks. */

/* The data put in one chunk. A SACK without gaps still fits beside it
 * (RFC 9260 6.9), and it never needs more than SCTP_MTU, whatever becomes of
 * the path; a larger packet takes two. */
static usz sctp_frag(const sctp* s) {
  usz room = sctp_pmdcs(s) - SCTP_SACK_LEN;
  usz each = s->plpmtu > SCTP_MTU ? room / 2 & ~(usz)3 : room;
  return each - sctp_dhdr(s);
}

static usz sctp_frag_blocks(const sctp* s, usz n) {
  const sctp_chain h = sctp_tx_chain((sctp*)s);
  usz              f = sctp_frag(s);
  return n / f * sctp_chain_blocks(&h, f) + sctp_chain_blocks(&h, n % f);
}

static int sctp_tx_room(const sctp* s, usz n) {
  usz f = sctp_frag(s);
  return SCTP_TX_BYTES - s->tx_held >= n &&
         s->tx_nfree >= sctp_frag_blocks(s, n) &&
         SCTP_TX_CHUNKS - (s->tx_end - s->tx_una) >= (n + f - 1) / f;
}

static u8 sctp_frag_flags(usz off, usz left, usz frag) {
  return (u8)((off == 0) * SCTP_F_BEGIN | (left <= frag) * SCTP_F_END);
}

static void sctp_tx_link(sctp* s, sctp_stream* t, u16 at) {
  if (t->pend++) {
    s->txq[t->tail].next = at;
  } else {
    t->head = at;
  }
  t->tail = at;
}

static void sctp_tx_queue(
    sctp* s, sctp_stream* t, const sctp_txent* e, wired_span data) {
  const sctp_chain h  = sctp_tx_chain(s);
  u16              at = s->tx_slot;
  s->tx_slot          = s->txq[at].next;
  s->txq[at]          = *e;
  s->txq[at].blk      = sctp_chain_put(&h, data);
  s->tx_held += e->len;
  s->tx_end++;
  sctp_tx_link(s, t, at);
}

/* What all chunks of the message have in common. */
static sctp_txent sctp_tx_like(const sctp_call* c, const sctp_sendopt* o) {
  return (sctp_txent){
      .expire = c->now + o->pr_value,
      .limit  = o->pr_value,
      .ppid   = o->ppid,
      .sid    = o->sid,
      .st     = SCTP_TX_QUEUED,
      .pr     = c->s->peer_fwd ? (u8)o->pr_kind : SCTP_PR_NONE,
  };
}

static void sctp_tx_split(
    sctp_call* c, sctp_stream* t, const sctp_sendopt* o, wired_span msg) {
  usz        f = sctp_frag(c->s);
  u8         u = o->unordered ? SCTP_F_UNORD : 0;
  sctp_txent e = sctp_tx_like(c, o);
  for (usz off = 0; off < msg.n; off += f) {
    usz n = u64_min(msg.n - off, f);
    e.fl  = sctp_frag_flags(off, msg.n - off, f) | u;
    e.len = (u16)n;
    sctp_tx_queue(c->s, t, &e, bytes_sub(msg, off, off + n));
    e.fsn++;
  }
}

static int sctp_takes_more(const sctp_stream* t) {
  return t && !(t->fl & (SCTP_ST_RST_WANT | SCTP_ST_RST_SENT));
}

/* The stream, 0 when n bytes do not fit or it is being reset. */
static sctp_stream* sctp_tx_stream(sctp* s, u16 sid, usz n) {
  sctp_stream* t = sctp_tx_room(s, n) ? sctp_stream_get(s, sid) : 0;
  return sctp_takes_more(t) ? t : 0;
}

int sctp_tx_push(sctp_call* c, const sctp_sendopt* o, wired_span msg) {
  sctp_stream* t = sctp_tx_stream(c->s, o->sid, msg.n);
  if (!t) {
    return 0;
  }
  sctp_sched_join(c->s, t);
  t->weight = o->weight ? o->weight : SCTP_WEIGHT;
  sctp_tx_split(c, t, o, msg);
  return 1;
}
