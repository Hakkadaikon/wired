#include "app/webrtc/sctp/sctp_impl.h"

/* The send queue: chunks in the order they were queued, tx_una .. tx_end.
 * A chunk gets its TSN (and its message an SSN) when first sent, so a
 * message that expires before that leaves no trace (RFC 3758 4.1 TR3). */

static usz sctp_frags(usz n) { return (n + SCTP_FRAG - 1) / SCTP_FRAG; }

static int sctp_tx_room(const sctp* s, usz n) {
  return SCTP_TX_BYTES - (s->tx_head - s->tx_tail) >= n &&
         SCTP_TX_CHUNKS - (s->tx_end - s->tx_una) >= sctp_frags(n);
}

static u32 sctp_tx_store(sctp* s, wired_span d) {
  u32 at    = s->tx_head;
  usz off   = at % SCTP_TX_BYTES;
  usz first = u64_min(d.n, SCTP_TX_BYTES - off);
  bytes_memcpy(s->tx_data + off, d.p, first);
  bytes_memcpy(s->tx_data, d.p + first, d.n - first);
  s->tx_head += (u32)d.n;
  return at;
}

static u8 sctp_frag_flags(usz off, usz left, int unordered) {
  return (u8)((off == 0) * SCTP_F_BEGIN | (left <= SCTP_FRAG) * SCTP_F_END |
              (unordered != 0) * SCTP_F_UNORD);
}

static void sctp_tx_split(sctp_call* c, const sctp_sendopt* o, wired_span msg) {
  sctp*      s = c->s;
  sctp_txent e = {
      .expire = c->now + o->pr_value,
      .limit  = o->pr_value,
      .ppid   = o->ppid,
      .sid    = o->sid,
      .st     = SCTP_TX_QUEUED,
      .pr     = s->peer_fwd ? (u8)o->pr_kind : SCTP_PR_NONE,
  };
  for (usz off = 0; off < msg.n; off += SCTP_FRAG) {
    usz n = u64_min(msg.n - off, SCTP_FRAG);
    e.fl  = sctp_frag_flags(off, msg.n - off, o->unordered);
    e.len = (u16)n;
    e.off = sctp_tx_store(s, bytes_sub(msg, off, off + n));
    *sctp_tx_at(s, s->tx_end++) = e;
  }
}

static sctp_stream* sctp_tx_stream(sctp* s, u16 sid) {
  sctp_stream* t = sctp_stream_get(s, sid);
  return t && !(t->fl & (SCTP_ST_RST_WANT | SCTP_ST_RST_SENT)) ? t : 0;
}

int sctp_tx_push(sctp_call* c, const sctp_sendopt* o, wired_span msg) {
  sctp_stream* t = 0;
  if (sctp_tx_room(c->s, msg.n)) {
    t = sctp_tx_stream(c->s, o->sid);
  }
  if (!t) {
    return 0;
  }
  t->pend++;
  sctp_tx_split(c, o, msg);
  return 1;
}

/* Change a chunk's state; flight and nrtx follow. */
void sctp_tx_state(sctp* s, sctp_txent* e, u8 st) {
  if (e->st == SCTP_TX_FLIGHT) {
    s->flight -= sctp_wire(e);
  }
  s->nrtx -= e->st == SCTP_TX_RTX;
  s->nrtx += st == SCTP_TX_RTX;
  e->st = st;
  if (st == SCTP_TX_FLIGHT) {
    s->flight += sctp_wire(e);
  }
}

static int sctp_tx_done(const sctp* s, const sctp_txent* e, u32 cum) {
  return e->st == SCTP_TX_DEAD ||
         (s->tx_una != s->tx_nxt && sctp_tsn_le(e->tsn, cum));
}

/* Free chunks up to TSN cum, and dead ones between. */
static void sctp_tx_pop(sctp* s) {
  sctp_txent* e = sctp_tx_at(s, s->tx_una);
  sctp_tx_state(s, e, SCTP_TX_ACKED);
  s->tx_tail += e->len;
  s->tx_nxt += s->tx_nxt == s->tx_una;
  s->tx_una++;
}

void sctp_tx_free_to(sctp* s, u32 cum) {
  while (s->tx_una != s->tx_end &&
         sctp_tx_done(s, sctp_tx_at(s, s->tx_una), cum)) {
    sctp_tx_pop(s);
  }
}

/* 6.3.3, 7.2.4. */
void sctp_tx_mark_rtx(sctp* s, sctp_txent* e) {
  sctp_tx_state(s, e, SCTP_TX_RTX);
  e->miss = 0;
}
