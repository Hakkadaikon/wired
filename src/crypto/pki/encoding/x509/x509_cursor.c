/* RFC 5280 4.1. Cursors positioned inside a tbsCertificate. */

#include "crypto/pki/encoding/x509/x509_impl.h"

/* Drop one optional IMPLICIT/EXPLICIT-tagged context element if the cursor
 * currently sits on it, else leave the cursor untouched. Used for version
 * [0], issuerUniqueID [1], and subjectUniqueID [2], all of which are
 * DER-optional and so must be probed by tag rather than counted as fixed
 * positions. */
static int skip_tagged_if_present(derseq* c, u8 want_tag) {
  wired_span val;
  if (derseq_at(c, want_tag)) {
    return derseq_next_tagged(c, want_tag, &val);
  }
  return 1;
}

int x509_tbs_cursor(wired_span tbs, derseq* c) {
  wired_span v;
  if (!der_seq(tbs, &v)) {
    return 0;
  }
  derseq_init(c, v);
  return skip_tagged_if_present(c, X509_VERSION_TAG);
}

/* RFC 5280 4.1. Drop issuerUniqueID [1] and subjectUniqueID [2] if either is
 * present; a v1 tbs (neither present) leaves the cursor untouched. */
static int skip_unique_ids(derseq* c) {
  if (!skip_tagged_if_present(c, X509_ISSUER_UID_TAG)) {
    return 0;
  }
  return skip_tagged_if_present(c, X509_SUBJECT_UID_TAG);
}

/* Position the cursor before the extensions [3] element. */
int x509_at_extensions(wired_span tbs, derseq* c) {
  if (!x509_tbs_cursor(tbs, c)) {
    return 0;
  }
  if (!derseq_skip(c, X509_EXT_SKIP)) {
    return 0;
  }
  return skip_unique_ids(c);
}
