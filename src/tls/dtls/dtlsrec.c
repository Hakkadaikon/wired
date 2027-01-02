#include "tls/dtls/dtlsrec.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtlskdf.h"
#include "tls/dtls/dtlsrec_impl.h"

int dtlsrec_win_fresh(const dtlsrec_win* w, u64 seq) {
  if (seq >= w->top) {
    return 1;
  }
  return w->top - 1 - seq < 64 && !(w->bits >> (w->top - 1 - seq) & 1);
}

/* The window moved up by n numbers. */
static u64 dtlsrec_win_shift(u64 bits, u64 n) { return n < 64 ? bits << n : 0; }

void dtlsrec_win_mark(dtlsrec_win* w, u64 seq) {
  if (seq < w->top) {
    w->bits |= (u64)1 << ((w->top - 1 - seq) & 63);
    return;
  }
  w->bits = dtlsrec_win_shift(w->bits, seq + 1 - w->top) | 1;
  w->top  = seq + 1;
}

/* cand lies more than half a cycle above expect and can go down one. */
static int dtlsrec_seq_high(u64 cand, u64 expect, u64 cycle) {
  return cand > expect + cycle / 2 && cand >= cycle;
}

u64 dtlsrec_seq_near(u64 expect, u64 low, unsigned bits) {
  u64 cycle = (u64)1 << bits;
  u64 cand  = (expect & ~(cycle - 1)) | low;
  if (cand + cycle / 2 < expect) {
    return cand + cycle;
  }
  return dtlsrec_seq_high(cand, expect, cycle) ? cand - cycle : cand;
}

static dtlsrec_key* dtlsrec_fresh_slot(dtlsrec_key slot[2], u64 epoch) {
  dtlsrec_key* k = &slot[epoch & 1];
  bytes_wipe(k, sizeof *k);
  k->epoch = epoch;
  k->live  = 1;
  return k;
}

void dtlsrec_key13(dtlsrec_key slot[2], const u8 secret[32], u64 epoch) {
  dtlsrec_key* k    = dtlsrec_fresh_slot(slot, epoch);
  wired_span   none = {0, 0};
  u8           key[16];
  dtlskdf_label(secret, "key", none, wired_mspan_of(key, 16));
  gcm_key_init(&k->aead, key);
  dtlskdf_label(secret, "sn", none, wired_mspan_of(key, 16));
  aes128_init(&k->sn, key);
  dtlskdf_label(secret, "iv", none, wired_mspan_of(k->iv, GCM_NONCE));
  bytes_wipe(key, sizeof key);
}

void dtlsrec_key12(dtlsrec_key slot[2], const u8 key[16], const u8 salt[4]) {
  dtlsrec_key* k = dtlsrec_fresh_slot(slot, 1);
  gcm_key_init(&k->aead, key);
  bytes_memcpy(k->iv, salt, 4);
}

void dtlsrec_nonce(const dtlsrec_key* k, u64 seq, u8 nonce[GCM_NONCE]) {
  u8 s[8];
  be_put_be64(s, seq);
  bytes_memcpy(nonce, k->iv, GCM_NONCE);
  for (usz i = 0; i < 8; i++) {
    nonce[4 + i] ^= s[i];
  }
}

dtlsrec_key* dtlsrec_find(dtlsrec_key slot[2], u64 epoch) {
  dtlsrec_key* k = &slot[epoch & 1];
  return k->live && k->epoch == epoch ? k : 0;
}

/* RFC 9147 4.1: 001xxxxx is a protected 1.3 record once 1.3 is chosen. */
static int dtlsrec_is13(const dtlsrec* r, u8 first) {
  return r->mode == DTLSREC_MODE_13 && (first & 0xe0) == 0x20;
}

int dtlsrec_read(dtlsrec* r, wired_mspan dg, usz* at, dtlsrec_rec* out) {
  if (*at >= dg.n) {
    return DTLSREC_STOP;
  }
  return dtlsrec_is13(r, dg.p[*at]) ? dtlsrec_read13(r, dg, at, out)
                                    : dtlsrec_read12(r, dg, at, out);
}

/* RFC 9147 4: a DTLSPlaintext carries at most 2^48-1 as its number. */
static usz dtlsrec_plain(
    dtlsrec* r, u8 type, wired_span body, u8* out, u64* seq) {
  if (r->seq0 > DTLSREC_SEQ_MAX) {
    return 0;
  }
  *seq = r->seq0++;
  dtlsrec_hdr12(out, type, *seq, body.n);
  bytes_memcpy(out + DTLSREC_HDR, body.p, body.n);
  return DTLSREC_HDR + body.n;
}

static usz dtlsrec_seal(
    const dtlsrec* r, dtlsrec_key* k, u8 type, wired_span body, u8* out) {
  return r->mode == DTLSREC_MODE_13 ? dtlsrec_seal13(k, type, body, out)
                                    : dtlsrec_seal12(k, type, body, out);
}

static int dtlsrec_can_send(const dtlsrec_key* k) {
  return k && k->seq <= DTLSREC_SEQ_MAX;
}

usz dtlsrec_write(
    dtlsrec* r, u64 epoch, u8 type, wired_span body, u8* out, u64* seq) {
  dtlsrec_key* k = dtlsrec_find(r->tx, epoch);
  if (epoch == 0) {
    return dtlsrec_plain(r, type, body, out, seq);
  }
  if (!dtlsrec_can_send(k)) {
    return 0;
  }
  *seq = k->seq;
  return dtlsrec_seal(r, k, type, body, out);
}

int dtlsrec_worn(const dtlsrec* r) {
  return r->rx[0].bad > DTLSREC_BAD_MAX || r->rx[1].bad > DTLSREC_BAD_MAX;
}
