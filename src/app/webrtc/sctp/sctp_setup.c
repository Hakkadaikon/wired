#include "app/webrtc/sctp/sctp_impl.h"
#include "common/platform/rng/rng.h"

/* The four-way handshake, INIT collisions and restarts (RFC 9260 5). */

int sctp_rand32(u32* v) {
  if (!rng_bytes((u8*)v, sizeof *v)) {
    return 0;
  }
  *v += *v == 0;
  return 1;
}

/* The Tie-Tags of this association (5.2.2): random, not its real tags. */
int sctp_rand_ties(sctp* s) {
  return sctp_rand32(&s->tie[0]) && sctp_rand32(&s->tie[1]);
}

void sctp_send_init(sctp_call* c) {
  sctp* s = c->s;
  u8    b[SCTP_INIT_LEN];
  usz   n = sctp_write_init(s, b, s->my_tag, s->my_itsn, SCTP_STREAM_MAX);
  sctp_drop(c); /* alone in its packet (6.10) */
  bytes_memcpy(sctp_add(c, SCTP_C_INIT, 0, n), b, n);
  c->sum     = SCTP_SUM_CRC;
  s->accept0 = s->cfg.zero_csum;
  sctp_arm(c, SCTP_T1, s->rto);
}

/* Cookie first in its packet, always with a CRC (RFC 9653 5.2). What was
 * to be said about chunks in front of the INIT ACK, which comes alone
 * (6.10), goes: the largest cookie needs the whole packet. */
void sctp_send_cookie(sctp_call* c) {
  sctp* s = c->s;
  sctp_drop(c);
  bytes_memcpy(
      sctp_add(c, SCTP_C_COOKIE, 0, s->cookie_len), s->cookie, s->cookie_len);
  c->sum = SCTP_SUM_CRC;
  sctp_arm(c, SCTP_T1, s->rto);
}

void sctp_t1(sctp_call* c) {
  if (sctp_strike(c, SCTP_MAX_INIT)) {
    return;
  }
  sctp_backoff(c->s);
  if (c->s->state == SCTP_COOKIE_WAIT) {
    sctp_send_init(c);
  } else {
    sctp_send_cookie(c);
  }
}

/* An INIT (ACK) that must be answered with ABORT: the cause, or 0. */
static int sctp_init_small(const sctp_peerinit* p) {
  return (p->rwnd < 1500) | !p->os | !p->mis;
}

u32 sctp_init_bad(const sctp_peerinit* p) {
  if (p->host) {
    return SCTP_E_ADDRESS;
  }
  return sctp_init_small(p) ? SCTP_E_INVALID : 0;
}

/* ABORT to tag; the association, if any, is not touched. */
void sctp_refuse(sctp_call* c, u32 tag, u32 cause) {
  sctp_drop(c);
  c->tag = tag;
  c->sum = SCTP_SUM_CRC;
  sctp_add_error(c, cause | SCTP_E_ON_ABORT, wired_span_of(0, 0));
  sctp_flush(c);
}

/* Our tag and TSN for an INIT ACK: those of our INIT while we wait on it
 * (5.2.1), else new ones (5.1, 5.2.2). */
static int sctp_ck_ours(const sctp* s, u32* w) {
  w[SCTP_CK_MY_TAG] = s->my_tag;
  w[SCTP_CK_MY_TSN] = s->my_itsn;
  if (sctp_in(s, SCTP_IN_SETUP)) {
    return 1;
  }
  return sctp_rand32(&w[SCTP_CK_MY_TAG]) && sctp_rand32(&w[SCTP_CK_MY_TSN]);
}

/* I-DATA is of use when both offer it (RFC 8260 2.2.1). */
u32 sctp_ext_bits(const sctp* s, const sctp_peerinit* p) {
  u32 il = (u32)(p->idata * SCTP_X_IDATA | p->ifwd * SCTP_X_IFWD);
  return (u32)(p->fwd * SCTP_X_FWD | p->rst * SCTP_X_RST |
               p->zero * SCTP_X_ZERO) |
         (s->cfg.interleave ? il : 0);
}

static void sctp_ck_peer(const sctp* s, const sctp_peerinit* p, u32* w) {
  int tie             = s->state >= SCTP_COOKIE_ECHOED;
  w[SCTP_CK_PEER_TAG] = p->tag;
  w[SCTP_CK_PEER_TSN] = p->tsn;
  w[SCTP_CK_RWND]     = p->rwnd;
  w[SCTP_CK_TIE_MY]   = tie ? s->tie[0] : 0;
  w[SCTP_CK_TIE_PEER] = tie ? s->tie[1] : 0;
  w[SCTP_CK_STREAMS]  = (u32)p->mis << 16 | p->os;
  w[SCTP_CK_EXT]      = sctp_ext_bits(s, p);
}

/* Each reported parameter inside an Unrecognized Parameter (3.3.3.1). */
static usz sctp_write_unk(const sctp_peerinit* p, u8* out) {
  wired_span unk = wired_span_of(p->unk, p->nunk), tlv;
  usz        off = 0, n = 0;
  while (sctp_next_tlv(unk, &off, &tlv)) {
    sctp_put_tlv(out + n, 8, 4 + tlv.n);
    bytes_memset(out + n + 4, 0, sctp_pad4(tlv.n));
    bytes_memcpy(out + n + 4, tlv.p, tlv.n);
    n += 4 + sctp_pad4(tlv.n);
  }
  return n;
}

static void sctp_send_init_ack(
    sctp_call* c, const sctp_peerinit* p, const u32* w, const u8* ck) {
  u8  b[SCTP_INIT_LEN + 4 + SCTP_COOKIE_LEN + 2 * sizeof p->unk];
  usz n =
      sctp_write_init(c->s, b, w[SCTP_CK_MY_TAG], w[SCTP_CK_MY_TSN], p->mis);
  sctp_put_tlv(b + n, 7, 4 + SCTP_COOKIE_LEN);
  bytes_memcpy(b + n + 4, ck, SCTP_COOKIE_LEN);
  n += 4 + SCTP_COOKIE_LEN;
  n += sctp_write_unk(p, b + n);
  sctp_drop(c);
  c->tag = p->tag;
  c->sum = SCTP_SUM_CRC;
  bytes_memcpy(sctp_add(c, SCTP_C_INIT_ACK, 0, n), b, n);
  c->s->accept0 = c->s->cfg.zero_csum;
  sctp_flush(c);
}

static void sctp_answer_init(sctp_call* c, const sctp_peerinit* p) {
  u32 w[SCTP_CK_WORDS];
  u8  ck[SCTP_COOKIE_LEN];
  if (!sctp_ck_ours(c->s, w)) {
    return;
  }
  sctp_ck_peer(c->s, p, w);
  if (sctp_cookie_seal(c, w, ck)) {
    sctp_send_init_ack(c, p, w, ck);
  }
}

static void sctp_take_init(sctp_call* c, const sctp_peerinit* p) {
  u32 bad = sctp_init_bad(p);
  if (bad) {
    sctp_refuse(c, p->tag, bad);
  } else if (c->s->state == SCTP_SHUT_ACK_SENT) {
    sctp_add_shut_ack(c); /* 9.2 */
  } else {
    sctp_answer_init(c, p);
  }
}

void sctp_on_init(sctp_call* c, const sctp_chunk* k) {
  sctp_peerinit p;
  if (sctp_parse_init(k->body, &p) && p.tag) {
    sctp_take_init(c, &p);
  }
}
