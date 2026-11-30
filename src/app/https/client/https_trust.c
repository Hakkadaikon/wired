#include "app/https/client/https.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/fio/fio.h"
#include "crypto/pki/encoding/pem/pem.h"

/* D4: decode into a separate DER buffer, never in place (pem_b64_decode
 * writes past each quad and the label is a view into the text). Base64
 * yields at most 3 bytes per 4, so der >= 3/4 pem never overflows. */
static int https_trust_sized(wired_mspan pem, wired_mspan der) {
  return der.n >= pem.n / 4 * 3;
}

/* 1 when a CERTIFICATE block (RFC 7468 5) is not stored: castore_add
 * refused it (malformed, or the store is full). Other labels: 0. */
static usz https_trust_one(castore* store, wired_span label, wired_span der) {
  static const u8 cert[] = "CERTIFICATE";
  if (!bytes_span_eq(label, wired_span_of(cert, sizeof(cert) - 1))) {
    return 0;
  }
  return !castore_add(store, der);
}

/* wired_pem_next returns 0 at the end and on a broken block alike, so a
 * broken block ends the walk (the roots after it are not loaded). */
static usz https_trust_add(
    wired_span text, wired_mspan der, castore* store, usz* skipped) {
  wired_obuf ob = obuf_of(der.p, der.n);
  wired_span label;
  usz        at = 0, start = 0;
  while (wired_pem_next(text, &at, &label, &ob)) {
    *skipped += https_trust_one(
        store, label, wired_span_of(der.p + start, ob.len - start));
    start = ob.len;
  }
  return store->count;
}

usz wired_https_load_trust(
    const char* path,
    wired_mspan pem,
    wired_mspan der,
    castore*    store,
    usz*        skipped) {
  ssz n;
  *skipped = 0;
  if (!https_trust_sized(pem, der)) {
    return 0;
  }
  n = wired_fio_read(path, pem); /* WIRED_FIO_ETOOBIG: fatal */
  if (n < 0) {
    return 0;
  }
  return https_trust_add(wired_span_of(pem.p, (usz)n), der, store, skipped);
}
