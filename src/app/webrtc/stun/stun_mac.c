#include "app/webrtc/stun/stun.h"
#include "app/webrtc/stun/stun_impl.h"
#include "common/bytes/crc/crc32.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/symmetric/hash/hash/hmac.h"
#include "crypto/symmetric/hash/hash/hmac_sha1.h"

/* MESSAGE-INTEGRITY, MESSAGE-INTEGRITY-SHA256 and FINGERPRINT. */

typedef struct {
  u16 type;
  usz len;
  void (*mac)(wired_span key, wired_span msg, u8* out);
} stun_mac_kind;

static const stun_mac_kind stun_mac_kinds[2] = {
    {STUN_MESSAGE_INTEGRITY, SHA1_DIGEST, hmac_sha1},
    {STUN_INTEGRITY_SHA256, SHA256_DIGEST, hmac_sha256}};

static const stun_mac_kind* stun_mac_of(u16 type) {
  return &stun_mac_kinds[type == STUN_INTEGRITY_SHA256];
}

usz stun_mac_len(u16 type) { return stun_mac_of(type)->len; }

void stun_mac(u16 type, wired_span key, wired_span head, u8 out[STUN_MAC_MAX]) {
  const stun_mac_kind* k = stun_mac_of(type);
  u8                   m[STUN_MSG_MAX];
  bytes_memcpy(m, head.p, head.n);
  be_put_be16(m + 2, (u16)(head.n - STUN_HDR + 4 + k->len));
  k->mac(key, wired_span_of(m, head.n), out);
}

u32 stun_fp(wired_span head) { return crc32_ieee(head) ^ STUN_FP_XOR; }

static int stun_fp_value_ok(wired_span dg, const stun_attr* a) {
  return a->v.n == 4 &&
         be_get_be32(a->v.p) == stun_fp(wired_span_of(dg.p, a->off));
}

int stun_fingerprint_ok(wired_span dg) {
  stun_attr a;
  return stun_find_to(dg, STUN_FINGERPRINT, dg.n, &a) && a.next == dg.n &&
         stun_fp_value_ok(dg, &a);
}

int stun_ok(wired_span dg) {
  return stun_wellformed(dg) && stun_fingerprint_ok(dg);
}

/* Anywhere in dg: SHA256 counts behind MESSAGE-INTEGRITY too. */
static int stun_mac_find(wired_span dg, stun_attr* a) {
  return stun_find_to(dg, STUN_INTEGRITY_SHA256, dg.n, a) ||
         stun_find_to(dg, STUN_MESSAGE_INTEGRITY, dg.n, a);
}

u16 stun_mac_type(wired_span dg) {
  stun_attr a;
  return stun_mac_find(dg, &a) ? a.type : 0;
}

int stun_mac_ok(wired_span dg, wired_span key) {
  stun_attr a;
  u8        want[STUN_MAC_MAX];
  if (!stun_mac_find(dg, &a) || a.v.n != stun_mac_len(a.type)) {
    return 0;
  }
  stun_mac(a.type, key, wired_span_of(dg.p, a.off), want);
  return !ct_diffn(want, a.v.p, a.v.n);
}
