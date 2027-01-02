#include "common/bytes/util/be.h"
#include "tls/dtls/dtlsrec_impl.h"

/* The unified header of RFC 9147 4: its length and that of the ciphertext
 * behind it. */

/* The length field at p: at most the *ct bytes that are left. */
static int dtlsrec_len13(const u8* p, usz* ct) {
  usz left = *ct;
  *ct      = be_get_be16(p);
  return *ct <= left;
}

static int dtlsrec_hdr_ok13(const u8* p, usz n, usz hdr) {
  return n >= hdr && !(p[0] & DTLSREC13_C);
}

int dtlsrec_lengths13(const u8* p, usz n, usz* hdr, usz* ct) {
  usz wide = dtlsrec_wide13(p[0]);
  usz len  = p[0] >> 1 & 2; /* L */
  *hdr     = 2 + wide + len;
  if (!dtlsrec_hdr_ok13(p, n, *hdr)) {
    return 0;
  }
  *ct = n - *hdr;
  return !len || dtlsrec_len13(p + 2 + wide, ct);
}
