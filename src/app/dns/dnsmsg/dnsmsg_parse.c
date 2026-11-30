#include "app/dns/dnsmsg/dnsmsg_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* RFC 1035 4.1.1 flags that must read QR=1, opcode 0, TC=0, RCODE 0 (AA,
 * RD, RA and Z are free). */
#define DNSMSG_FLAGS_MASK 0xFA0F
#define DNSMSG_FLAGS_WANT 0x8000

static int dnsmsg_id_ok(wired_span r, wired_span q);
static int dnsmsg_hdr_ok(wired_span r);
static int dnsmsg_q_eq(wired_span r, wired_span q);
static int dnsmsg_head_ok(wired_span r, wired_span q);

/* The response covers the query's length (so the 12-octet header) and
 * echoes its ID. */
static int dnsmsg_id_ok(wired_span r, wired_span q) {
  return r.n >= q.n && be_get_be16(r.p) == be_get_be16(q.p);
}

static int dnsmsg_hdr_ok(wired_span r) {
  u16 f = be_get_be16(r.p + 2);
  return (f & DNSMSG_FLAGS_MASK) == DNSMSG_FLAGS_WANT &&
         be_get_be16(r.p + 4) == 1;
}

/* The question, uncompressed, equals the query's: ASCII case folded (DNS
 * 0x20); the query's length octets, QTYPE and QCLASS are never letters,
 * so folding them changes nothing and a pointer octet never matches. */
static int dnsmsg_q_eq(wired_span r, wired_span q) {
  u8 d = 0;
  for (usz i = DNSMSG_HDR_LEN; i < q.n; i++) {
    d |= (u8)(ascii_lower(r.p[i]) ^ ascii_lower(q.p[i]));
  }
  return d == 0;
}

int dnsmsg_for_query(wired_span resp, wired_span query) {
  return dnsmsg_id_ok(resp, query) && dnsmsg_q_eq(resp, query);
}

static int dnsmsg_head_ok(wired_span r, wired_span q) {
  return dnsmsg_for_query(r, q) && dnsmsg_hdr_ok(r);
}

usz dnsmsg_parse_answer(wired_span resp, wired_span query, u8 addr[16]) {
  if (!dnsmsg_head_ok(resp, query)) {
    return 0;
  }
  return dnsmsg_answers(
      resp, query.n, be_get_be16(query.p + query.n - 4), addr);
}
