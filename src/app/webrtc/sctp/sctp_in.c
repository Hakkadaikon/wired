#include "app/webrtc/sctp/sctp_impl.h"

/* One received packet: RFC 9260 8.4, 8.5, 6.10, and the chunk table. */

static int sctp_on_abort(sctp_call* c, const sctp_chunk* k) {
  (void)k;
  sctp_die(c, SCTP_DOWN_ABORT);
  return 0;
}

/* Chunks by type, shortest body, and the states that take them; in any
 * other state a known chunk is passed over. */
static const struct {
  u8  type;
  u8  min;
  u32 states;
  int (*fn)(sctp_call* c, const sctp_chunk* k);
} sctp_kinds[] = {
    {SCTP_C_DATA, 12, SCTP_IN_TAKES, sctp_on_data},
    {SCTP_C_INIT, 0, 0, 0},
    {SCTP_C_INIT_ACK, 16, SCTP_IN(SCTP_COOKIE_WAIT), sctp_on_init_ack},
    {SCTP_C_SACK, 12, SCTP_IN_SENDS, sctp_on_sack},
    {SCTP_C_HB, 0, SCTP_IN_SENDS | SCTP_IN(SCTP_COOKIE_ECHOED), sctp_on_hb},
    {SCTP_C_HB_ACK, 0, SCTP_IN_SENDS, sctp_on_hb_ack},
    {SCTP_C_ABORT, 0, SCTP_IN_ANY, sctp_on_abort},
    {SCTP_C_SHUTDOWN, 4, SCTP_IN_ANY_UP, sctp_on_shutdown},
    {SCTP_C_SHUT_ACK, 0, SCTP_IN(SCTP_SHUT_SENT) | SCTP_IN(SCTP_SHUT_ACK_SENT),
     sctp_on_shut_ack},
    {SCTP_C_ERROR, 0, SCTP_IN_ANY, sctp_on_error},
    {SCTP_C_COOKIE, 0, 0, 0},
    {SCTP_C_COOKIE_ACK, 0, SCTP_IN(SCTP_COOKIE_ECHOED), sctp_on_cookie_ack},
    {SCTP_C_SHUT_DONE, 0, SCTP_IN(SCTP_SHUT_ACK_SENT), sctp_on_shut_done},
    {SCTP_C_RECONFIG, 4, SCTP_IN_SENDS, sctp_on_reconfig},
    {SCTP_C_FWD_TSN, 4, SCTP_IN_TAKES, sctp_on_fwd},
    {SCTP_C_IDATA, 16, SCTP_IN_TAKES, sctp_on_idata},
    {SCTP_C_IFWD_TSN, 4, SCTP_IN_TAKES, sctp_on_ifwd},
};

#define SCTP_NKINDS (sizeof sctp_kinds / sizeof sctp_kinds[0])

static usz sctp_kind_row(u8 type) {
  usz i = 0;
  while (i < SCTP_NKINDS && sctp_kinds[i].type != type) {
    i++;
  }
  return i;
}

/* 3.2: bit 6 asks for a report, bit 7 to go on. */
static int sctp_unknown(sctp_call* c, const sctp_chunk* k) {
  if (k->type & 0x40) {
    sctp_add_error(c, SCTP_E_CHUNK_TYPE, k->raw);
  }
  return k->type >> 7;
}

static int sctp_kind_takes(const sctp* s, usz i, const sctp_chunk* k) {
  return sctp_in(s, sctp_kinds[i].states) && k->body.n >= sctp_kinds[i].min;
}

static int sctp_dispatch(sctp_call* c, const sctp_chunk* k) {
  usz i = sctp_kind_row(k->type);
  if (i == SCTP_NKINDS) {
    return sctp_unknown(c, k);
  }
  return sctp_kind_takes(c->s, i, k) ? sctp_kinds[i].fn(c, k) : 1;
}

static int sctp_open(const sctp* s) {
  return s->state != SCTP_CLOSED && !s->aborting;
}

/* A callback of the chunk before, or of the cookie, may have ended it. */
static int sctp_chunk_next(
    const sctp_call* c, wired_span pkt, usz* off, sctp_chunk* k) {
  return sctp_open(c->s) && sctp_next_chunk(pkt, off, k);
}

static void sctp_chunks(sctp_call* c, wired_span pkt, usz off) {
  sctp_chunk k;
  while (sctp_chunk_next(c, pkt, &off, &k) && sctp_dispatch(c, &k)) {
  }
}

/* What is never answered without an association (8.4). */
static int sctp_ootb_silent(const sctp_chunk* k) {
  static const u32 silent[] = {
      SCTP_C_ABORT, SCTP_C_SHUT_DONE, SCTP_C_COOKIE_ACK};
  return u32_in(k->type, silent, 3) ||
         (k->type == SCTP_C_ERROR && sctp_stale_cookie(k->body));
}

static int sctp_ootb_quiet(wired_span pkt) {
  sctp_chunk k;
  usz        off = SCTP_HDR;
  while (sctp_next_chunk(pkt, &off, &k)) {
    if (sctp_ootb_silent(&k)) {
      return 1;
    }
  }
  return 0;
}

/* Answer with the tag reflected and the T bit set. */
static void sctp_reflect(sctp_call* c, u8 type, u32 tag) {
  c->tag = tag;
  c->sum = SCTP_SUM_CRC;
  (void)sctp_add(c, type, SCTP_F_T, 0);
  sctp_flush(c);
}

static void sctp_ootb(sctp_call* c, wired_span pkt, u32 tag) {
  if (tag && !sctp_ootb_quiet(pkt)) {
    sctp_reflect(c, SCTP_C_ABORT, tag);
  }
}

/* INIT: tag 0 and nothing else in the packet (8.5.1 A). */
static void sctp_in_init(
    sctp_call* c, wired_span pkt, const sctp_chunk* k, u32 tag) {
  if (!tag && SCTP_HDR + sctp_pad4(k->raw.n) >= pkt.n) {
    sctp_on_init(c, k);
  }
}

static void sctp_in_cookie(
    sctp_call* c, wired_span pkt, const sctp_chunk* k, u32 tag) {
  if (sctp_on_cookie(c, k, tag)) {
    sctp_chunks(c, pkt, SCTP_HDR + sctp_pad4(k->raw.n));
  }
}

/* 8.5.1 E: before the association stands, SHUTDOWN ACK is out of the
 * blue. */
static void sctp_in_shut_ack(
    sctp_call* c, wired_span pkt, const sctp_chunk* k, u32 tag) {
  (void)k;
  if (sctp_in(c->s, SCTP_IN(SCTP_CLOSED) | SCTP_IN_SETUP)) {
    sctp_reflect(c, SCTP_C_SHUT_DONE, tag);
  } else if (tag == c->s->my_tag) {
    sctp_chunks(c, pkt, SCTP_HDR);
  }
}

/* 8.5.1 B, C: our tag, or the peer's reflected. */
static u32 sctp_end_tag(const sctp* s, u8 flags) {
  return flags & SCTP_F_T ? s->peer_tag : s->my_tag;
}

static void sctp_in_end(
    sctp_call* c, wired_span pkt, const sctp_chunk* k, u32 tag) {
  if (tag && tag == sctp_end_tag(c->s, k->flags)) {
    sctp_chunks(c, pkt, SCTP_HDR);
  }
}

static void sctp_in_other(
    sctp_call* c, wired_span pkt, const sctp_chunk* k, u32 tag) {
  (void)k;
  if (c->s->state == SCTP_CLOSED) {
    sctp_ootb(c, pkt, tag);
  } else if (tag == c->s->my_tag) {
    sctp_chunks(c, pkt, SCTP_HDR);
  }
}

typedef void (*sctp_in_fn)(
    sctp_call* c, wired_span pkt, const sctp_chunk* k, u32 tag);

/* The first chunk decides how the tag is checked. */
static sctp_in_fn sctp_in_rule(u8 type) {
  static const sctp_in_fn fn[SCTP_C_SHUT_DONE + 1] = {
      [SCTP_C_INIT] = sctp_in_init,         [SCTP_C_ABORT] = sctp_in_end,
      [SCTP_C_SHUT_ACK] = sctp_in_shut_ack, [SCTP_C_COOKIE] = sctp_in_cookie,
      [SCTP_C_SHUT_DONE] = sctp_in_end,
  };
  return type <= SCTP_C_SHUT_DONE && fn[type] ? fn[type] : sctp_in_other;
}

static int sctp_ports_ok(const sctp* s, wired_span pkt) {
  return be_get_be16(pkt.p) == s->cfg.remote_port &&
         be_get_be16(pkt.p + 2) == s->cfg.local_port;
}

static int sctp_hdr_ok(const sctp* s, wired_span pkt) {
  return pkt.n >= SCTP_HDR + 4 && sctp_ports_ok(s, pkt) && sctp_sum_ok(s, pkt);
}

void sctp_receive(sctp_call* c, wired_span pkt) {
  sctp_chunk k;
  usz        off = SCTP_HDR;
  if (sctp_hdr_ok(c->s, pkt) && sctp_next_chunk(pkt, &off, &k)) {
    sctp_in_rule(k.type)(c, pkt, &k, be_get_be32(pkt.p + 4));
  }
}
