#include "common/bytes/util/bytes.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "tls/record/tlsrec.h"

void tlsrec_ku_next(tlsrec_dir* d, u8 secret[32]) {
  static const hkdf_label l = {"traffic upd", 11, {0, 0}};
  u8                      next[32];
  hkdf_expand_label(secret, &l, wired_mspan_of(next, sizeof(next)));
  bytes_memcpy(secret, next, sizeof(next));
  bytes_wipe(next, sizeof(next));
  tlsrec_keys(d, secret);
}
