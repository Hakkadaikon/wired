#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/crc/crc32.h"

/* A length field at p + 2 that covers its own header and stays in n. */
static int sctp_len_ok(const u8* p, usz n) {
  u16 len = be_get_be16(p + 2);
  return len >= 4 && len <= n;
}

int sctp_next_tlv(wired_span v, usz* off, wired_span* tlv) {
  if (*off + 4 > v.n) {
    return 0;
  }
  if (!sctp_len_ok(v.p + *off, v.n - *off)) {
    return 0;
  }
  *tlv = wired_span_of(v.p + *off, be_get_be16(v.p + *off + 2));
  *off += sctp_pad4(tlv->n);
  return 1;
}

int sctp_next_chunk(wired_span pkt, usz* off, sctp_chunk* k) {
  if (!sctp_next_tlv(pkt, off, &k->raw)) {
    return 0;
  }
  k->type  = k->raw.p[0];
  k->flags = k->raw.p[1];
  k->body  = bytes_sub(k->raw, 4, k->raw.n);
  return 1;
}

static u32 sctp_crc(wired_span pkt) {
  static const u8 zero[4] = {0};
  u32             crc     = crc32c_sum(0, bytes_sub(pkt, 0, 8));
  crc                     = crc32c_sum(crc, wired_span_of(zero, 4));
  return crc32c_sum(crc, bytes_sub(pkt, SCTP_HDR, pkt.n));
}

/* The CRC goes out least significant byte first (appendix A), unlike
 * every other field. */
static void sctp_put_crc(u8* p, u32 crc) {
  for (usz i = 0; i < 4; i++) {
    p[i] = (u8)(crc >> (8 * i));
  }
}

static int sctp_zero_ok(const sctp* s, wired_span pkt) {
  return s->accept0 && be_get_be32(pkt.p + 8) == 0;
}

/* 6.8, RFC 9653 5.3. */
int sctp_sum_ok(const sctp* s, wired_span pkt) {
  u8 want[4];
  if (sctp_zero_ok(s, pkt)) {
    return 1;
  }
  sctp_put_crc(want, sctp_crc(pkt));
  return bytes_span_eq(wired_span_of(want, 4), bytes_sub(pkt, 8, 12));
}

void sctp_put_tlv(u8* p, u16 type, usz len) {
  be_put_be16(p, type);
  be_put_be16(p + 2, (u16)len);
}

u8* sctp_add(sctp_call* c, u8 type, u8 flags, usz len) {
  usz size = sctp_pad4(4 + len);
  u8* p    = c->buf + c->n;
  if (c->n + size > c->cap) {
    return 0;
  }
  bytes_memset(p, 0, size);
  sctp_put_tlv(p, (u16)(type << 8 | flags), 4 + len);
  c->n += size;
  return p + 4;
}

u8* sctp_add_ctl(sctp_call* c, u8 type, u8 flags, usz len) {
  if (c->n + len + SCTP_SACK_ROOM > c->cap) {
    return 0;
  }
  return sctp_add(c, type, flags, len);
}

void sctp_add_error(sctp_call* c, u32 cause, wired_span info) {
  u8  type = cause & SCTP_E_ON_ABORT ? SCTP_C_ABORT : SCTP_C_ERROR;
  u8* p    = sctp_add_ctl(c, type, (u8)(cause >> 9), 4 + info.n);
  if (p) {
    sctp_put_tlv(p, (u8)cause, 4 + info.n);
    bytes_memcpy(p + 4, info.p, info.n);
  }
}

void sctp_drop(sctp_call* c) {
  c->n   = SCTP_HDR;
  c->cap = SCTP_MTU;
  c->tag = 0;
  c->sum = SCTP_SUM_AUTO;
}

/* RFC 9653 5.2: zero only when the peer declared it. */
static int sctp_may_zero(const sctp_call* c) {
  return c->sum == SCTP_SUM_AUTO && c->s->peer0;
}

static void sctp_seal(sctp_call* c) {
  be_put_be16(c->buf, c->s->cfg.local_port);
  be_put_be16(c->buf + 2, c->s->cfg.remote_port);
  be_put_be32(c->buf + 4, c->tag ? c->tag : c->s->peer_tag);
  be_put_be32(c->buf + 8, 0);
  if (!sctp_may_zero(c)) {
    sctp_put_crc(c->buf + 8, sctp_crc(wired_span_of(c->buf, c->n)));
  }
}

void sctp_flush(sctp_call* c) {
  if (c->n > SCTP_HDR) {
    sctp_seal(c);
    c->io->send(c->io->ctx, wired_span_of(c->buf, c->n));
  }
  sctp_drop(c);
}
