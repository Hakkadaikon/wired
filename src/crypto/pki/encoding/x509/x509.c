/* RFC 5280 4.1.2.1. version is [0] EXPLICIT, optional and default v1. */
/* RFC 5280 4.1. issuerUniqueID is [1] IMPLICIT, subjectUniqueID is [2]
 * IMPLICIT; both optional (v2/v3 only). */
/* RFC 5280 4.1.2.9. extensions is [3] EXPLICIT. */
/* RFC 5280 4.1. tbs elements before extensions (version excluded):
 * serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo. */

#include "crypto/pki/encoding/x509/x509_impl.h"

static int alg_oid(wired_span alg, x509* out);
static int outer_next(derseq* c, wired_span* whole, der_tlv* e);
static int take_tbs(derseq* c, x509* out);
static int take_alg(derseq* c, x509* out);
static int take_sig(derseq* c, x509* out);
static int take_fields(wired_span seq, x509* out);
static int skip_tagged_if_present(derseq* c, u8 want_tag);
static int skip_unique_ids(derseq* c);

/* RFC 5280 4.1.1.2. signatureAlgorithm ::= SEQUENCE { algorithm OID,
 * parameters ANY OPTIONAL }. View the OID value and the parameter octets
 * that follow it. */
static int alg_oid(wired_span alg, x509* out) {
  derseq c;
  derseq_init(&c, alg);
  if (!derseq_next_tagged(&c, DER_OID, &out->sig_alg_oid)) {
    return 0;
  }
  out->sig_alg_params = wired_span_of(c.p + c.off, c.len - c.off);
  return 1;
}

/* Read one element of the outer SEQUENCE, keeping its header-included span
 * (the signed bytes for tbsCertificate). */
static int outer_next(derseq* c, wired_span* whole, der_tlv* e) {
  const u8*  start = c->p + c->off;
  wired_span val;
  if (!derseq_next(c, &e->tag, &val)) {
    return 0;
  }
  e->val = val;
  *whole = wired_span_of(start, (usz)(c->p + c->off - start));
  return 1;
}

/* RFC 5280 4.1. tbsCertificate: keep the header-included span (signed bytes).
 */
static int take_tbs(derseq* c, x509* out) {
  der_tlv e;
  if (!outer_next(c, &out->tbs, &e)) {
    return 0;
  }
  return e.tag == DER_SEQUENCE;
}

/* RFC 5280 4.1.1.2. signatureAlgorithm: pull out its OID. */
static int take_alg(derseq* c, x509* out) {
  wired_span whole;
  der_tlv    e;
  if (!outer_next(c, &whole, &e)) {
    return 0;
  }
  if (e.tag != DER_SEQUENCE) {
    return 0;
  }
  return alg_oid(e.val, out);
}

/* RFC 5280 4.1.1.3. signatureValue: a BIT STRING. */
static int take_sig(derseq* c, x509* out) {
  wired_span whole;
  der_tlv    e;
  if (!outer_next(c, &whole, &e)) {
    return 0;
  }
  out->sig = e.val;
  return e.tag == DER_BIT_STRING;
}

/* RFC 5280 4.1. The three fields in order: tbs, algorithm, signature. */
static int take_fields(wired_span seq, x509* out) {
  derseq c;
  derseq_init(&c, seq);
  return take_tbs(&c, out) && take_alg(&c, out) && take_sig(&c, out);
}

/* RFC 5280 4.1.2.1. Version ::= INTEGER { v1(0), v2(1), v3(2) }. An
 * explicit v1 (DEFAULT) is accepted deliberately, as common stacks do. */
static int x509v_value_ok(der_tlv t) {
  return t.tag == DER_INTEGER && t.val.n == 1 && t.val.p[0] <= 2;
}

/* The INTEGER is valid and fills the [0] wrapper w exactly. */
static int x509v_int_ok(der_tlv t, wired_span w) {
  return x509v_value_ok(t) && t.used == w.n;
}

/* Read the INTEGER inside the [0] EXPLICIT wrapper w into *v. */
static int x509v_int(wired_span w, u8* v) {
  der_tlv t;
  if (!der_read(w, &t) || !x509v_int_ok(t, w)) {
    return 0;
  }
  *v = t.val.p[0];
  return 1;
}

/* RFC 5280 4.1.2.1. An absent version means v1 (0). */
static int x509v_take(derseq* c, u8* v) {
  wired_span w;
  *v = 0;
  if (!derseq_at(c, X509_VERSION_TAG)) {
    return 1;
  }
  return derseq_next_tagged(c, X509_VERSION_TAG, &w) && x509v_int(w, v);
}

/* Optional element tag, allowed only when version v >= need. */
static int x509v_opt(derseq* c, u8 tag, u8 need, u8 v) {
  wired_span val;
  if (!derseq_at(c, tag)) {
    return 1;
  }
  return v >= need && derseq_next_tagged(c, tag, &val);
}

/* RFC 5280 4.1.2.8. issuerUniqueID [1], subjectUniqueID [2]: v2 or v3. */
static int x509v_uids_ok(derseq* c, u8 v) {
  return x509v_opt(c, X509_ISSUER_UID_TAG, 1, v) &&
         x509v_opt(c, X509_SUBJECT_UID_TAG, 1, v);
}

/* RFC 5280 4.1 / 4.1.2.9. [1], [2], then extensions [3] (v3 only), each at
 * most once and in order, and nothing after them. */
static int x509v_tail_ok(derseq* c, u8 v) {
  return x509v_uids_ok(c, v) && x509v_opt(c, X509_EXTENSIONS_TAG, 2, v) &&
         c->off == c->len;
}

static int x509v_walk(derseq* c) {
  u8 v;
  return x509v_take(c, &v) && derseq_skip(c, X509_EXT_SKIP) &&
         x509v_tail_ok(c, v);
}

/* RFC 5280 4.1.2.1: the version agrees with the fields the tbs carries. */
static int x509v_consistent(wired_span tbs) {
  wired_span s;
  derseq     c;
  if (!der_seq(tbs, &s)) {
    return 0;
  }
  derseq_init(&c, s);
  return x509v_walk(&c);
}

int x509_parse(wired_span cert, x509* out) {
  wired_span seq;
  return der_seq(cert, &seq) && take_fields(seq, out) &&
         x509v_consistent(out->tbs);
}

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
