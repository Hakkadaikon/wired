#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/record/tlsrec_impl.h"
#include "transport/packet/protect/protect/protect.h"

static i64 tlsrec_whole(wired_span in, usz len) {
  return in.n < TLSREC_HDR + len ? 0 : (i64)(TLSREC_HDR + len);
}

i64 tlsrec_deframe(wired_span in) {
  usz len;
  if (in.n < TLSREC_HDR) {
    return 0;
  }
  len = be_get_be16(in.p + 3);
  if (len > TLSREC_CT_MAX) {
    return -1;
  }
  return tlsrec_whole(in, len);
}

/* RFC 9846 5.1 header at the end of out (room already checked). */
static u8* tlsrec_head(wired_obuf* out, u8 type, u8 minor, usz len) {
  u8* r = out->p + out->len;
  r[0]  = type;
  r[1]  = 3;
  r[2]  = minor;
  be_put_be16(r + 3, (u16)len);
  out->len += TLSREC_HDR + len;
  return r + TLSREC_HDR;
}

static int tlsrec_fits(usz pt_n, usz ct_n, const wired_obuf* out) {
  return pt_n <= TLSREC_PLAIN_MAX && out->cap - out->len >= TLSREC_HDR + ct_n;
}

usz tlsrec_put_plain(u8 type, u8 minor, wired_span pt, wired_obuf* out) {
  if (!tlsrec_fits(pt.n, pt.n, out)) {
    return 0;
  }
  bytes_memcpy(tlsrec_head(out, type, minor, pt.n), pt.p, pt.n);
  return TLSREC_HDR + pt.n;
}

/* RFC 9846 5.3: nonce = iv XOR the left-padded sequence number (the QUIC
 * packet-protection nonce has the same shape). */
void tlsrec_aead(const tlsrec_dir* d, aes128* a, u8 nonce[GCM_NONCE]) {
  aes128_init(a, d->key);
  protect_nonce(d->iv, d->seq, nonce);
}

usz tlsrec_seal(tlsrec_dir* d, u8 type, wired_span pt, wired_obuf* out) {
  usz    ct_n = pt.n + 1 + GCM_TAG;
  u8     nonce[GCM_NONCE];
  aes128 a;
  u8*    body;
  /* RFC 9846 5.5: stop before the AES-GCM limit; the caller closes */
  if (d->seq >= TLSREC_SEAL_LIMIT || !tlsrec_fits(pt.n, ct_n, out)) {
    return 0;
  }
  body = tlsrec_head(out, TLSREC_APPDATA, 3, ct_n);
  bytes_memcpy(body, pt.p, pt.n);
  body[pt.n] = type;
  tlsrec_aead(d, &a, nonce);
  gcm_seal(
      &(gcm_ctx){&a, nonce, wired_span_of(body - TLSREC_HDR, TLSREC_HDR)},
      wired_span_of(body, pt.n + 1), body);
  bytes_wipe(&a, sizeof(a));
  d->seq++;
  return TLSREC_HDR + ct_n;
}
