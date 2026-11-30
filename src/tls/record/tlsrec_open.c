#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/record/tlsrec_impl.h"

/* The inner plaintext's length without its trailing zero padding. */
static usz tlsrec_unpad(wired_span in) {
  usz n = in.n;
  while (n > 0 && in.p[n - 1] == 0) {
    n--;
  }
  return n;
}

/* RFC 8446 5.4: the content type is the last non-zero octet. */
static int tlsrec_inner(wired_span in, u8* type, wired_span* content) {
  usz n = tlsrec_unpad(in);
  if (n == 0) {
    return 0; /* unexpected_message */
  }
  *type    = in.p[n - 1];
  *content = wired_span_of(in.p, n - 1);
  return 1;
}

/* Room for a tag and a content type, at most 2^14 + 1 inner octets
 * (RFC 8446 5.2 record_overflow), and a sequence number left. */
static int tlsrec_can_open(const tlsrec_dir* d, usz ct_n) {
  return ct_n > GCM_TAG && ct_n - GCM_TAG <= TLSREC_PLAIN_MAX + 1 &&
         d->seq != ~(u64)0;
}

static int tlsrec_decrypt(
    tlsrec_dir* d, wired_mspan rec, u8* type, wired_span* content) {
  usz    ct_n = rec.n - TLSREC_HDR;
  u8*    body = rec.p + TLSREC_HDR;
  u8     nonce[GCM_NONCE];
  aes128 a;
  int    ok;
  if (!tlsrec_can_open(d, ct_n)) {
    return 0;
  }
  tlsrec_aead(d, &a, nonce);
  ok = gcm_open(
      &(gcm_ctx){&a, nonce, wired_span_of(rec.p, TLSREC_HDR)},
      wired_span_of(body, ct_n), body);
  bytes_wipe(&a, sizeof(a));
  if (!ok) {
    return 0; /* bad_record_mac */
  }
  d->seq++;
  return tlsrec_inner(wired_span_of(body, ct_n - GCM_TAG), type, content);
}

/* RFC 8446 5.1: an unprotected record carries at most 2^14 octets
 * (record_overflow). */
static int tlsrec_plain(wired_mspan rec, u8* type, wired_span* content) {
  if (rec.n - TLSREC_HDR > TLSREC_PLAIN_MAX) {
    return 0;
  }
  *type    = rec.p[0];
  *content = wired_span_of(rec.p + TLSREC_HDR, rec.n - TLSREC_HDR);
  return 1;
}

static int tlsrec_framed(wired_mspan rec) {
  return rec.n >= TLSREC_HDR &&
         rec.n == TLSREC_HDR + (usz)be_get_be16(rec.p + 3);
}

int tlsrec_open(tlsrec_dir* d, wired_mspan rec, u8* type, wired_span* content) {
  if (!tlsrec_framed(rec)) {
    return 0;
  }
  if (rec.p[0] == TLSREC_APPDATA) {
    return tlsrec_decrypt(d, rec, type, content);
  }
  return tlsrec_plain(rec, type, content);
}
