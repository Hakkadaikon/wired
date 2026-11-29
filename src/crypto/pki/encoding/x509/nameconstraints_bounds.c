#include "crypto/pki/encoding/x509/nameconstraints_impl.h"

static int nc_min_zero(u8 tag, wired_span v);
static int fields_bounded(derseq* c);
static int subtree_bounded(wired_span sub);
static int subtrees_bounded(wired_span subtrees);
static int half_bounded(wired_span seq, u8 half);
static int seq_all(wired_span s, u8 want, int (*ok)(wired_span));
static int elem_ok(u8 tag, u8 want, wired_span v, int (*ok)(wired_span));
static int atv_well_formed(wired_span atv);
static int rdn_well_formed(wired_span rdn);
static int dn_well_formed(wired_span name);
static int dn_pair_well_formed(wired_span a, wired_span b);

/* An explicit minimum of 0 is the DEFAULT, i.e. no constraint. */
static int nc_min_zero(u8 tag, wired_span v) {
  return tag == NC_MINIMUM_TAG && v.n == 1 && v.p[0] == 0;
}

/* Any GeneralSubtree field after base other than minimum 0. */
static int fields_bounded(derseq* c) {
  u8         tag;
  wired_span v;
  while (derseq_next(c, &tag, &v)) {
    if (!nc_min_zero(tag, v)) {
      return 1;
    }
  }
  return 0;
}

/* GeneralSubtree ::= SEQUENCE { base, minimum [0] DEFAULT 0, maximum [1]
 * OPTIONAL }: 1 if minimum != 0 or maximum is present. */
static int subtree_bounded(wired_span sub) {
  derseq c;
  derseq_init(&c, sub);
  if (!derseq_skip(&c, 1)) {
    return 0;
  }
  return fields_bounded(&c);
}

/* Some GeneralSubtree of a GeneralSubtrees SEQUENCE is bounded. */
static int subtrees_bounded(wired_span subtrees) {
  derseq     c;
  u8         tag;
  wired_span e;
  derseq_init(&c, subtrees);
  while (derseq_next(&c, &tag, &e)) {
    if (subtree_bounded(e)) {
      return 1;
    }
  }
  return 0;
}

/* One half (permitted/excluded) carries a bounded subtree. */
static int half_bounded(wired_span seq, u8 half) {
  wired_span subtrees;
  if (!x509_nc_half(seq, half, &subtrees)) {
    return 0;
  }
  return subtrees_bounded(subtrees);
}

/* RFC 5280 4.2.1.10: either half carries a minimum/maximum. */
int x509_nc_bounded(wired_span seq) {
  return half_bounded(seq, NC_PERMITTED_TAG) ||
         half_bounded(seq, NC_EXCLUDED_TAG);
}

/* Every element of content span s carries tag want and satisfies ok, and
 * the span holds nothing that does not parse as an element. */
static int seq_all(wired_span s, u8 want, int (*ok)(wired_span)) {
  derseq     c;
  u8         tag;
  wired_span v;
  derseq_init(&c, s);
  while (derseq_next(&c, &tag, &v)) {
    if (!elem_ok(tag, want, v, ok)) {
      return 0;
    }
  }
  return c.off == c.len;
}

static int elem_ok(u8 tag, u8 want, wired_span v, int (*ok)(wired_span)) {
  return tag == want && ok(v);
}

/* AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY }. */
static int atv_well_formed(wired_span atv) {
  derseq     c;
  u8         tag;
  wired_span v;
  derseq_init(&c, atv);
  if (!derseq_next_tagged(&c, DER_OID, &v)) {
    return 0;
  }
  if (!derseq_next(&c, &tag, &v)) {
    return 0;
  }
  return c.off == c.len;
}

/* RDN ::= SET SIZE (1..MAX) OF AttributeTypeAndValue. */
static int rdn_well_formed(wired_span rdn) {
  return rdn.n != 0 && seq_all(rdn, DER_SEQUENCE, atv_well_formed);
}

/* RFC 5280 4.1.2.4: Name ::= SEQUENCE OF RDN, RDN ::= SET OF ATV. */
static int dn_well_formed(wired_span name) {
  wired_span seq;
  return der_seq(name, &seq) && seq_all(seq, DER_SET, rdn_well_formed);
}

static int dn_pair_well_formed(wired_span a, wired_span b) {
  return dn_well_formed(a) && dn_well_formed(b);
}

/* RFC 5280 4.2.1.10: name may be within an excludedSubtrees directoryName
 * base. A base or name that does not parse cannot be shown outside, so it
 * counts as within (fail closed). */
int x509_dn_within_excluded(wired_span base, wired_span name) {
  return !dn_pair_well_formed(base, name) || x509_dn_prefix_maybe(base, name);
}
