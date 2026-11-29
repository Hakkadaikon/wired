#include "crypto/pki/trust/castore/castore.h"

#include "common/bytes/util/bytes.h"
#include "crypto/pki/encoding/x509/x509.h"

void castore_init(castore* s, castore_entry* roots, usz cap) {
  s->roots = roots;
  s->cap   = cap;
  s->count = 0;
}

/* A DER blob that parses as a certificate is acceptable to register. */
static int parses_as_cert(wired_span cert_der) {
  x509 c;
  return x509_parse(cert_der, &c);
}

int castore_add(castore* s, wired_span cert_der) {
  if (s->count >= s->cap) {
    return 0;
  }
  if (!parses_as_cert(cert_der)) {
    return 0;
  }
  s->roots[s->count] = cert_der;
  s->count++;
  return 1;
}

/* A non-empty kid equal to ski: an empty (absent) AKI never matches. */
static int ski_matches(wired_span ski, wired_span kid) {
  return kid.n != 0 && bytes_span_eq(ski, kid);
}

/* RFC 5280 4.2.1.2. 1 if the entry carries a subjectKeyIdentifier equal to
 * kid. */
static int entry_ski_is(wired_span entry, wired_span kid) {
  x509       c;
  wired_span ski;
  if (!x509_parse(entry, &c)) {
    return 0;
  }
  if (!x509_ski(c.tbs, &ski)) {
    return 0;
  }
  return ski_matches(ski, kid);
}

int castore_find_by_ski(const castore* s, wired_span kid, wired_span* root) {
  for (usz i = 0; i < s->count; i++) {
    if (entry_ski_is(s->roots[i], kid)) {
      *root = s->roots[i];
      return 1;
    }
  }
  return 0;
}
