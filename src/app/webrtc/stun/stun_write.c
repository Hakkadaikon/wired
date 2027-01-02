#include "app/webrtc/stun/stun.h"
#include "app/webrtc/stun/stun_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* n more octets at the end of the message, or 0 (and w failed) when they do
 * not fit the buffer or a message. */
static u8* stun_w_take(stun_w* w, usz n) {
  u8* p = w->out->p + w->out->len;
  w->ok &= obuf_fits(w->out, n) & (w->out->len + n <= STUN_MSG_MAX);
  if (!w->ok) {
    return 0;
  }
  w->out->len += n;
  return p;
}

static wired_span stun_w_head(const stun_w* w) {
  return wired_span_of(w->out->p, w->out->len);
}

void stun_w_open(stun_w* w, wired_obuf* out, u16 type, const u8* txid) {
  u8* p;
  out->len = 0;
  w->out   = out;
  w->ok    = 1;
  p        = stun_w_take(w, STUN_HDR);
  if (!p) {
    return;
  }
  be_put_be16(p, type);
  be_put_be16(p + 2, 0);
  be_put_be32(p + 4, STUN_COOKIE);
  bytes_memcpy(p + 8, txid, STUN_TXID);
}

void stun_w_attr(stun_w* w, u16 type, wired_span v) {
  usz pad = (0 - v.n) & 3;
  u8* p   = stun_w_take(w, 4 + v.n + pad);
  if (!p) {
    return;
  }
  be_put_be16(p, type);
  be_put_be16(p + 2, (u16)v.n);
  bytes_memcpy(p + 4, v.p, v.n);
  bytes_memset(p + 4 + v.n, 0, pad);
}

/* X-Address: the address XOR cookie and transaction ID, which lie side by
 * side in the header from offset 4. */
void stun_w_xaddr(stun_w* w, const rtcaddr* a) {
  usz n = rtcaddr_len(a);
  u8  v[20];
  if (!w->ok) {
    return;
  }
  v[0] = 0;
  v[1] = (u8)(1 + (a->v6 != 0));
  be_put_be16(v + 2, (u16)(a->port ^ (STUN_COOKIE >> 16)));
  for (usz i = 0; i < n; i++) {
    v[4 + i] = a->addr[i] ^ w->out->p[4 + i];
  }
  stun_w_attr(w, STUN_XOR_MAPPED_ADDRESS, wired_span_of(v, 4 + n));
}

#define STUN_REASON_MAX 32 /* ours are all shorter */

void stun_w_error(stun_w* w, u16 code, const char* reason) {
  u8  v[4 + STUN_REASON_MAX] = {0, 0, (u8)(code / 100), (u8)(code % 100)};
  usz n                      = wired_cstr_nlen(reason, STUN_REASON_MAX);
  bytes_memcpy(v + 4, reason, n);
  stun_w_attr(w, STUN_ERROR_CODE, wired_span_of(v, 4 + n));
}

void stun_w_unknown(stun_w* w, wired_span dg) {
  u8        v[STUN_MSG_MAX / 2]; /* 2 octets for 4 or more in dg */
  stun_attr a   = {0};
  usz       n   = 0;
  usz       end = stun_covered(dg);
  for (usz off = STUN_HDR; off < end; off = a.next) {
    (void)stun_attr_at(dg, off, &a);
    be_put_be16(v + n, a.type);
    n += 2 * (usz)stun_type_unknown(a.type);
  }
  stun_w_attr(w, STUN_UNKNOWN_ATTRIBUTES, wired_span_of(v, n));
}

void stun_w_mac(stun_w* w, u16 type, wired_span key) {
  u8 mac[STUN_MAC_MAX];
  if (!w->ok) {
    return;
  }
  stun_mac(type, key, stun_w_head(w), mac);
  stun_w_attr(w, type, wired_span_of(mac, stun_mac_len(type)));
}

int stun_w_close(stun_w* w) {
  u8* p = stun_w_take(w, 8);
  if (!p) {
    w->out->len = 0;
    return 0;
  }
  be_put_be16(w->out->p + 2, (u16)(w->out->len - STUN_HDR));
  be_put_be16(p, STUN_FINGERPRINT);
  be_put_be16(p + 2, 4);
  be_put_be32(p + 4, stun_fp(wired_span_of(w->out->p, w->out->len - 8)));
  return 1;
}
