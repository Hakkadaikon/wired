#include "app/dns/dnsmsg/dnsmsg.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

static int  dnsmsg_seal(u8* o, usz* lp, usz end);
static usz  dnsmsg_name_put(u8* o, wired_span host);
static void dnsmsg_hdr_put(u8* out, u16 txid);
static int  dnsmsg_query_ok(wired_span host, u16 qtype);

/* The label whose length octet is o[*lp] ends at o[end]: store its length
 * and start the next label at end. 1 if it is 1..63 octets (RFC 1035
 * 2.3.4). */
static int dnsmsg_seal(u8* o, usz* lp, usz end) {
  usz n  = end - *lp - 1;
  o[*lp] = (u8)n;
  *lp    = end;
  return n - 1 < 63; /* unsigned: n == 0 wraps past 63 */
}

/* RFC 1035 3.1: host "a.bc" -> 01 'a' 02 'b' 'c' 00, written shifted by one
 * so each '.' slot becomes the next label's length. Returns the encoded
 * length, or 0 on an empty or over-long label. */
static usz dnsmsg_name_put(u8* o, wired_span host) {
  usz lp = 0;
  int ok = 1;
  for (usz i = 0; i < host.n; i++) {
    o[i + 1] = host.p[i];
    if (host.p[i] == '.') {
      ok &= dnsmsg_seal(o, &lp, i + 1);
    }
  }
  ok &= dnsmsg_seal(o, &lp, host.n + 1);
  o[host.n + 1] = 0;
  return (usz)ok * (host.n + 2);
}

/* RFC 1035 4.1.1: ID, flags RD=1 only, QDCOUNT 1, other counts 0. */
static void dnsmsg_hdr_put(u8* out, u16 txid) {
  bytes_memset(out, 0, DNSMSG_HDR_LEN);
  be_put_be16(out, txid);
  out[2] = 0x01;
  out[5] = 1;
}

/* host fits a 255-octet name (2 more for the first length and the root)
 * and qtype is one dnsmsg_parse_answer can take. */
static int dnsmsg_query_ok(wired_span host, u16 qtype) {
  return host.n <= DNSMSG_NAME_MAX - 2 &&
         (qtype == DNSMSG_TYPE_A || qtype == DNSMSG_TYPE_AAAA);
}

usz dnsmsg_build_query(
    u8 out[DNSMSG_QUERY_MAX], u16 txid, wired_span host, u16 qtype) {
  usz nl;
  if (!dnsmsg_query_ok(host, qtype)) {
    return 0;
  }
  nl = dnsmsg_name_put(out + DNSMSG_HDR_LEN, host);
  if (nl == 0) {
    return 0;
  }
  dnsmsg_hdr_put(out, txid);
  be_put_be16(out + DNSMSG_HDR_LEN + nl, qtype);
  be_put_be16(out + DNSMSG_HDR_LEN + nl + 2, DNSMSG_CLASS_IN);
  return DNSMSG_HDR_LEN + nl + 4;
}
