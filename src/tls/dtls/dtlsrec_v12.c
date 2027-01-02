#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtlsrec_impl.h"

/* DTLSPlaintext (both versions) and the 1.2 protected record. */

#define DTLSREC_EXPL 8                  /* nonce_explicit, RFC 5288 3 */
#define DTLSREC_CT12_MAX (16384 + 2048) /* RFC 5246 6.2.3 */

/* RFC 5246 6.2.3.3: epoch and seq | type | version | plaintext length, the
 * first 11 bytes as they are on the wire. */
static void dtlsrec_aad12(const u8* hdr, usz plain, u8 aad[13]) {
  bytes_memcpy(aad, hdr + 3, 8);
  bytes_memcpy(aad + 8, hdr, 3);
  be_put_be16(aad + 11, (u16)plain);
}

void dtlsrec_hdr12(u8* out, u8 type, u64 epoch_seq, usz len) {
  out[0] = type;
  be_put_be16(out + 1, DTLSREC_VERSION);
  be_put_be64(out + 3, epoch_seq);
  be_put_be16(out + 11, (u16)len);
}

usz dtlsrec_seal12(dtlsrec_key* k, u8 type, wired_span body, u8* out) {
  u8  aad[13], nonce[GCM_NONCE];
  u64 es = k->epoch << 48 | k->seq++;
  dtlsrec_hdr12(out, type, es, DTLSREC_EXPL + body.n + GCM_TAG);
  dtlsrec_aad12(out, body.n, aad);
  /* unique per key, as RFC 5288 3 requires: the record's own number */
  be_put_be64(out + DTLSREC_HDR, es);
  dtlsrec_nonce(k, es, nonce);
  gcm_key_seal(
      &k->aead, nonce, wired_span_of(aad, sizeof aad), body,
      out + DTLSREC_HDR + DTLSREC_EXPL);
  return DTLSREC_OVERHEAD + body.n;
}

static int dtlsrec_len12_ok(usz n) {
  return n >= DTLSREC_EXPL + GCM_TAG && n <= DTLSREC_CT12_MAX;
}

/* Decrypt the fragment f of the record at hdr in place. */
static int dtlsrec_open12(
    dtlsrec_key* k, const u8* hdr, wired_mspan f, dtlsrec_rec* out) {
  u8  aad[13], nonce[GCM_NONCE];
  usz ct = f.n - DTLSREC_EXPL;
  u8* p  = f.p + DTLSREC_EXPL;
  dtlsrec_aad12(hdr, ct - GCM_TAG, aad);
  dtlsrec_nonce(k, be_get_be64(f.p), nonce);
  if (!gcm_key_open(
          &k->aead, nonce, wired_span_of(aad, sizeof aad), wired_span_of(p, ct),
          p)) {
    k->bad++;
    return DTLSREC_SKIP;
  }
  dtlsrec_win_mark(&k->win, out->seq);
  out->body = wired_span_of(p, ct - GCM_TAG);
  return DTLSREC_GOT;
}

/* RFC 6347 4.1.2.6: 1.2 checks for a replay before it decrypts. */
static int dtlsrec_take12(
    dtlsrec_key* k, const u8* hdr, wired_mspan f, dtlsrec_rec* out) {
  if (!dtlsrec_win_fresh(&k->win, out->seq) || !dtlsrec_len12_ok(f.n)) {
    return DTLSREC_SKIP;
  }
  return dtlsrec_open12(k, hdr, f, out);
}

/* Content types a plaintext header may carry, per mode, as bits from 20:
 * before the version is known only handshake (RFC 9147 4.1 for 1.3). */
static int dtlsrec_type_ok(int mode, u8 type) {
  static const u8 set[3] = {
      [DTLSREC_MODE_NONE] = 1 << 2,
      [DTLSREC_MODE_12]   = 1 << 0 | 1 << 1 | 1 << 2 | 1 << 3,
      [DTLSREC_MODE_13]   = 1 << 1 | 1 << 2 | 1 << 6};
  u8 i = (u8)(type - DTLSREC_CCS);
  return i < 8 && (set[mode] >> i & 1);
}

/* RFC 9147 4.1: 1.3 protects with the other header only. */
static int dtlsrec_allowed12(int mode, const dtlsrec_rec* out) {
  return dtlsrec_type_ok(mode, out->type) &&
         (out->epoch == 0 || mode == DTLSREC_MODE_12);
}

/* An epoch 0 record needs no key and no replay window: its number is not
 * authentic, and a forged one must not shut out the real ones. */
static int dtlsrec_body12(
    dtlsrec* r, const u8* hdr, wired_mspan f, dtlsrec_rec* out) {
  dtlsrec_key* k = dtlsrec_find(r->rx, out->epoch);
  if (out->epoch == 0) {
    out->body = wired_span_of(f.p, f.n);
    return DTLSREC_GOT;
  }
  return k ? dtlsrec_take12(k, hdr, f, out) : DTLSREC_SKIP;
}

static int dtlsrec_framed12(wired_span s) {
  return s.n >= DTLSREC_HDR && s.n - DTLSREC_HDR >= (usz)be_get_be16(s.p + 11);
}

int dtlsrec_read12(dtlsrec* r, wired_mspan dg, usz* at, dtlsrec_rec* out) {
  u8* p = dg.p + *at;
  usz n;
  if (!dtlsrec_framed12(wired_span_of(p, dg.n - *at))) {
    return DTLSREC_STOP;
  }
  n = be_get_be16(p + 11);
  *at += DTLSREC_HDR + n;
  out->type  = p[0];
  out->epoch = be_get_be16(p + 3);
  out->seq   = be_get_be64(p + 3) & DTLSREC_SEQ_MAX;
  if (!dtlsrec_allowed12(r->mode, out)) {
    return DTLSREC_SKIP;
  }
  return dtlsrec_body12(r, p, wired_mspan_of(p + DTLSREC_HDR, n), out);
}
