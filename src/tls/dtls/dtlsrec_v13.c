#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtlsrec_impl.h"

/* DTLSCiphertext: the unified header 001CSLEE of RFC 9147 4. */

#define DTLSREC13_CT_MAX (16384 + 256)

/* RFC 9147 4.2.3: XOR n header bytes at seq with the leading bytes of
 * AES-ECB(sn_key, first 16 ciphertext bytes). */
static void dtlsrec_mask13(const dtlsrec_key* k, const u8* ct, u8* seq, usz n) {
  u8 m[AES_BLOCK];
  aes128_encrypt(&k->sn, ct, m);
  for (usz i = 0; i < n; i++) {
    seq[i] ^= m[i];
  }
}

usz dtlsrec_seal13(dtlsrec_key* k, u8 type, wired_span body, u8* out) {
  u8  nonce[GCM_NONCE];
  u64 seq = k->seq++;
  usz n   = body.n + 1;
  out[0]  = (u8)(0x20 | DTLSREC13_S | DTLSREC13_L | (k->epoch & 3));
  be_put_be16(out + 1, (u16)seq);
  be_put_be16(out + 3, (u16)(n + GCM_TAG));
  bytes_memcpy(out + 5, body.p, body.n);
  out[5 + body.n] = type;
  dtlsrec_nonce(k, seq, nonce);
  gcm_key_seal(
      &k->aead, nonce, wired_span_of(out, 5), wired_span_of(out + 5, n),
      out + 5);
  dtlsrec_mask13(k, out + 5, out + 1, 2);
  return 5 + n + GCM_TAG;
}

/* RFC 9147 4.2.3: 16 bytes for the mask; here at least a type and a tag. */
static int dtlsrec_ct13_ok(usz ct) {
  return ct >= GCM_TAG + 1 && ct <= DTLSREC13_CT_MAX;
}

static usz dtlsrec_unpad13(const u8* p, usz n) {
  while (n && p[n - 1] == 0) {
    n--;
  }
  return n;
}

/* DTLSInnerPlaintext (RFC 9846 5.2): content, type, zeros. */
static int dtlsrec_inner13(const u8* p, usz n, dtlsrec_rec* out) {
  n = dtlsrec_unpad13(p, n);
  if (n == 0) {
    return DTLSREC_SKIP;
  }
  out->type = p[n - 1];
  out->body = wired_span_of(p, n - 1);
  return DTLSREC_GOT;
}

/* Unmask the number, then decrypt in place. */
static int dtlsrec_open13(
    dtlsrec_key* k, wired_mspan hdr, wired_mspan ct, dtlsrec_rec* out) {
  u8  nonce[GCM_NONCE];
  usz wide = dtlsrec_wide13(hdr.p[0]);
  dtlsrec_mask13(k, ct.p, hdr.p + 1, 1 + wide);
  out->epoch = k->epoch;
  out->seq   = dtlsrec_seq_near(
      k->win.top, wide ? be_get_be16(hdr.p + 1) : hdr.p[1],
      8 + 8 * (unsigned)wide);
  dtlsrec_nonce(k, out->seq, nonce);
  return gcm_key_open(
      &k->aead, nonce, wired_span_of(hdr.p, hdr.n), wired_span_of(ct.p, ct.n),
      ct.p);
}

/* A record that does not open stays as it came, for another association to
 * try (RFC 9147 5.11, note). */
static int dtlsrec_spoiled13(dtlsrec_key* k, wired_mspan hdr, wired_mspan ct) {
  dtlsrec_mask13(k, ct.p, hdr.p + 1, 1 + dtlsrec_wide13(hdr.p[0]));
  k->bad++;
  return DTLSREC_SKIP;
}

/* A record not received before, which counts as received now. */
static int dtlsrec_once13(
    dtlsrec_key* k, u64 seq, wired_span inner, dtlsrec_rec* out) {
  if (!dtlsrec_win_fresh(&k->win, seq)) {
    return DTLSREC_SKIP;
  }
  dtlsrec_win_mark(&k->win, seq);
  return dtlsrec_inner13(inner.p, inner.n, out);
}

/* RFC 9147 4.5.1: the replay check follows deprotection, or its timing
 * would tell the record number. */
static int dtlsrec_take13(
    dtlsrec_key* k, wired_mspan hdr, wired_mspan ct, dtlsrec_rec* out) {
  if (!dtlsrec_ct13_ok(ct.n)) {
    return DTLSREC_SKIP;
  }
  if (!dtlsrec_open13(k, hdr, ct, out)) {
    return dtlsrec_spoiled13(k, hdr, ct);
  }
  return dtlsrec_once13(k, out->seq, wired_span_of(ct.p, ct.n - GCM_TAG), out);
}

/* RFC 9147 4.2.2: the held epoch whose low two bits match. */
static dtlsrec_key* dtlsrec_pick13(dtlsrec* r, u8 bits) {
  dtlsrec_key* k = &r->rx[bits & 1];
  return k->live && (k->epoch & 3) == bits ? k : 0;
}

int dtlsrec_read13(dtlsrec* r, wired_mspan dg, usz* at, dtlsrec_rec* out) {
  u8*          p = dg.p + *at;
  usz          hdr, ct;
  dtlsrec_key* k = dtlsrec_pick13(r, p[0] & 3);
  if (!dtlsrec_lengths13(p, dg.n - *at, &hdr, &ct)) {
    return DTLSREC_STOP;
  }
  *at += hdr + ct;
  return k ? dtlsrec_take13(
                 k, wired_mspan_of(p, hdr), wired_mspan_of(p + hdr, ct), out)
           : DTLSREC_SKIP;
}
