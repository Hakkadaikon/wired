#include "app/dns/dnsmsg/dnsmsg_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* One resource record (RFC 1035 4.1.3); rd is RDATA's offset. */
typedef struct {
  u16 type;
  u16 cls;
  usz rd;
  usz rdlen;
} dnsmsg_rr;

static usz dnsmsg_term_len(wired_span r, usz i);
static int dnsmsg_skip_name(wired_span r, usz* off);
static int dnsmsg_fixed_ok(wired_span r, usz o);
static int dnsmsg_rr_next(wired_span r, usz* off, dnsmsg_rr* rr);
static int dnsmsg_hit(const dnsmsg_rr* rr, u16 qtype);
static int dnsmsg_take(wired_span r, const dnsmsg_rr* rr, u8 addr[16]);
static int dnsmsg_rr_step(wired_span r, usz* off, u16 qtype, u8 addr[16]);

/* Octets of the name terminator at r.p[i]: root label 1, pointer 2, and
 * 0 for the reserved 01/10 label types or the end of the message. */
static usz dnsmsg_term_len(wired_span r, usz i) {
  if (i >= r.n) {
    return 0;
  }
  return (usz)(r.p[i] == 0) + 2u * (usz)(r.p[i] >= 0xC0);
}

/* RFC 1035 4.1.4: skip an owner name without following a pointer (a
 * pointer ends the name). 1 ok. */
static int dnsmsg_skip_name(wired_span r, usz* off) {
  usz i = *off;
  usz t;
  while (i < r.n && (u8)(r.p[i] - 1) < 63) {
    i += 1u + r.p[i];
  }
  t    = dnsmsg_term_len(r, i);
  *off = i + t;
  return t != 0;
}

/* TYPE CLASS TTL RDLENGTH (10 octets) and the RDATA fit in r. */
static int dnsmsg_fixed_ok(wired_span r, usz o) {
  return o + 10 <= r.n && o + 10 + be_get_be16(r.p + o + 8) <= r.n;
}

static int dnsmsg_rr_next(wired_span r, usz* off, dnsmsg_rr* rr) {
  usz o = *off;
  if (!dnsmsg_skip_name(r, &o) || !dnsmsg_fixed_ok(r, o)) {
    return 0;
  }
  rr->type  = be_get_be16(r.p + o);
  rr->cls   = be_get_be16(r.p + o + 2);
  rr->rdlen = be_get_be16(r.p + o + 8);
  rr->rd    = o + 10;
  *off      = rr->rd + rr->rdlen;
  return 1;
}

static int dnsmsg_hit(const dnsmsg_rr* rr, u16 qtype) {
  return rr->type == qtype && rr->cls == DNSMSG_CLASS_IN;
}

/* RFC 1035 3.4.1 / RFC 3596 2.2: A RDATA is 4 octets, AAAA 16. */
static int dnsmsg_take(wired_span r, const dnsmsg_rr* rr, u8 addr[16]) {
  usz want = 4u + 12u * (usz)(rr->type == DNSMSG_TYPE_AAAA);
  if (rr->rdlen != want) {
    return -1;
  }
  bytes_memcpy(addr, r.p + rr->rd, want);
  return (int)want;
}

/* -1 malformed, 0 another type (keep looking), 4/16 the address taken. */
static int dnsmsg_rr_step(wired_span r, usz* off, u16 qtype, u8 addr[16]) {
  dnsmsg_rr rr;
  if (!dnsmsg_rr_next(r, off, &rr)) {
    return -1;
  }
  if (!dnsmsg_hit(&rr, qtype)) {
    return 0;
  }
  return dnsmsg_take(r, &rr, addr);
}

usz dnsmsg_answers(wired_span r, usz off, u16 qtype, u8 addr[16]) {
  u16 an = be_get_be16(r.p + 6);
  int st = 0;
  for (u16 k = 0; k < an && st == 0; k++) {
    st = dnsmsg_rr_step(r, &off, qtype, addr);
  }
  return (usz)(st > 0) * (usz)st; /* -1 malformed and 0 none both fail */
}
