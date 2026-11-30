#include "crypto/kdf/hkdf/hkdf.h"
#include "tls/record/tlsrec.h"

void tlsrec_keys(tlsrec_dir* d, const u8 secret[32]) {
  static const hkdf_label key = {"key", 3, {0, 0}};
  static const hkdf_label iv  = {"iv", 2, {0, 0}};
  hkdf_expand_label(secret, &key, wired_mspan_of(d->key, sizeof(d->key)));
  hkdf_expand_label(secret, &iv, wired_mspan_of(d->iv, sizeof(d->iv)));
  d->seq = 0;
}
