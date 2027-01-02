#include "app/webrtc/stun/stun.h"

#include "app/webrtc/stun/stun_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

/* Value octets plus 0-3 of padding (RFC 8489 14). */
static usz stun_padded(usz n) { return (n + 3) & ~(usz)3; }

static int stun_size_ok(usz n) { return n >= STUN_HDR && n <= STUN_MSG_MAX; }

/* RFC 8489 5: two zero bits, the cookie, and a length that is a multiple of
 * four and ends with the datagram. dg holds a header. */
static int stun_header_ok(wired_span dg) {
  u32 bad = (dg.p[0] & 0xc0u) | (dg.n & 3);
  bad |= be_get_be32(dg.p + 4) ^ STUN_COOKIE;
  return !bad && be_get_be16(dg.p + 2) + (usz)STUN_HDR == dg.n;
}

/* dg.n and off are multiples of 4, so off < dg.n leaves a whole header. */
int stun_attr_at(wired_span dg, usz off, stun_attr* a) {
  const u8* p = dg.p + off;
  usz       n = be_get_be16(p + 2);
  a->type     = be_get_be16(p);
  a->v        = wired_span_of(p + 4, n);
  a->off      = off;
  a->next     = off + 4 + stun_padded(n);
  return a->next <= dg.n;
}

static int stun_attrs_ok(wired_span dg) {
  stun_attr a;
  usz       off = STUN_HDR;
  while (off < dg.n && stun_attr_at(dg, off, &a)) {
    off = a.next;
  }
  return off == dg.n;
}

int stun_wellformed(wired_span dg) {
  return stun_size_ok(dg.n) && stun_header_ok(dg) && stun_attrs_ok(dg);
}

u16 stun_type(wired_span dg) { return be_get_be16(dg.p); }

const u8* stun_txid(wired_span dg) { return dg.p + 8; }

int stun_find_to(wired_span dg, u16 type, usz end, stun_attr* a) {
  for (usz off = STUN_HDR; off < end; off = a->next) {
    (void)stun_attr_at(dg, off, a); /* dg is well formed */
    if (a->type == type) {
      return 1;
    }
  }
  return 0;
}

usz stun_covered(wired_span dg) {
  static const u16 mac[2] = {STUN_MESSAGE_INTEGRITY, STUN_INTEGRITY_SHA256};
  stun_attr        a;
  usz              end = dg.n;
  for (usz i = 0; i < 2; i++) {
    end = stun_find_to(dg, mac[i], end, &a) ? a.off : end;
  }
  return end;
}

int stun_find(wired_span dg, u16 type, stun_attr* a) {
  return stun_find_to(dg, type, stun_covered(dg), a);
}

int stun_has(wired_span dg, u16 type, usz n) {
  stun_attr a;
  return stun_find(dg, type, &a) && a.v.n == n;
}

/* REALM, NONCE, USERHASH and PASSWORD-ALGORITHM belong to the long-term
 * mechanism, which ICE has no use for: unknown here. */
int stun_type_unknown(u16 type) {
  static const u32 known[] = {
      STUN_MAPPED_ADDRESS,     STUN_USERNAME,           STUN_MESSAGE_INTEGRITY,
      STUN_ERROR_CODE,         STUN_UNKNOWN_ATTRIBUTES, STUN_INTEGRITY_SHA256,
      STUN_XOR_MAPPED_ADDRESS, STUN_PRIORITY,           STUN_USE_CANDIDATE};
  return type < 0x8000 && !u32_in(type, known, sizeof known / sizeof known[0]);
}

int stun_has_unknown(wired_span dg) {
  stun_attr a;
  usz       end = stun_covered(dg);
  for (usz off = STUN_HDR; off < end; off = a.next) {
    (void)stun_attr_at(dg, off, &a);
    if (stun_type_unknown(a.type)) {
      return 1;
    }
  }
  return 0;
}

int stun_is_request(wired_span dg) {
  return stun_ok(dg) && stun_type(dg) == STUN_BINDING_REQUEST;
}

int stun_peek_ufrag(wired_span dg, wired_span* ours) {
  stun_attr a;
  usz       colon;
  if (!stun_is_request(dg) || !stun_find(dg, STUN_USERNAME, &a)) {
    return 0;
  }
  colon = bytes_find(a.v, 0, ':');
  *ours = bytes_sub(a.v, 0, colon);
  return colon < a.v.n;
}
