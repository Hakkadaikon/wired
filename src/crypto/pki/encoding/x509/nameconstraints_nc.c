#include "crypto/pki/encoding/x509/nameconstraints_impl.h"

static int san_entry_ok(wired_span seq, u8 tag, wired_span e);
static int san_list_ok(wired_span seq, wired_span gn);
static int child_san_ok(wired_span seq, wired_span child_tbs);
static int child_subject_ok(wired_span seq, wired_span child_tbs);
static int nc_usable(wired_span seq);
static int nc_admit(wired_span seq, wired_span child_tbs);

/* One SAN GeneralNames entry. */
static int san_entry_ok(wired_span seq, u8 tag, wired_span e) {
  if (tag != NC_DNSNAME_TAG) {
    return x509_san_other_entry_ok(seq, tag, e);
  }
  return x509_typed_name_ok(
      seq, tag, e, x509_nc_dns_within, x509_nc_dns_within);
}

/* Every entry of the child's SAN GeneralNames is admitted. */
static int san_list_ok(wired_span seq, wired_span gn) {
  derseq     c;
  u8         tag;
  wired_span e;
  derseq_init(&c, gn);
  while (derseq_next(&c, &tag, &e)) {
    if (!san_entry_ok(seq, tag, e)) {
      return 0;
    }
  }
  return 1;
}

/* The child's SAN, if present, is admitted entry by entry; a malformed SAN
 * extension fails closed. */
static int child_san_ok(wired_span seq, wired_span child_tbs) {
  wired_span raw, gn;
  if (!x509_find_ext(
          child_tbs, wired_span_of(nc_oid_san, sizeof(nc_oid_san)), &raw)) {
    return 1;
  }
  if (!der_seq(raw, &gn)) {
    return 0;
  }
  return san_list_ok(seq, gn);
}

/* The child's subject Name against the directoryName subtrees; an
 * unreadable subject fails closed. */
static int child_subject_ok(wired_span seq, wired_span child_tbs) {
  wired_span subj;
  if (!x509_subject(child_tbs, &subj)) {
    return 0;
  }
  return x509_typed_name_ok(
      seq, NC_DIRECTORYNAME_TAG, subj, x509_dn_within_base,
      x509_dn_within_excluded);
}

/* The extension is one this SDK will evaluate at all: no malformed
 * iPAddress base, and within the GeneralSubtree count bound. */
static int nc_usable(wired_span seq) {
  return !x509_ip_bases_malformed(seq) && !x509_nc_too_many(seq);
}

/* A usable extension admits the child's subject and its names. */
static int nc_admit(wired_span seq, wired_span child_tbs) {
  if (!nc_usable(seq)) {
    return 0;
  }
  if (!child_subject_ok(seq, child_tbs)) {
    return 0;
  }
  return child_san_ok(seq, child_tbs);
}

int x509_name_constraints_admit(wired_span issuer_tbs, wired_span child_tbs) {
  wired_span seq;
  if (!x509_nc_locate(issuer_tbs, &seq)) {
    return 1;
  }
  return nc_admit(seq, child_tbs);
}
