#include "crypto/pki/encoding/x509/dirstring_impl.h"

/* X.680 universal tag of BMPString. UniversalString needs no tag check:
 * every 4-octet code unit starts with 0x00, an octet x509_dirstring_maybe_equal
 * already treats as undecided. */
#define DIRSTRING_TAG_BMP 0x1e

/* One AttributeTypeAndValue: type OID, value tag, value content octets. */
typedef struct {
  wired_span oid;
  u8         tag;
  wired_span val;
} dirstring_atv;

static int atv_parts(wired_span atv, dirstring_atv* p);
static int atv_pair(
    wired_span a, wired_span b, dirstring_atv* pa, dirstring_atv* pb);
static int atv_ci_equal(wired_span a, wired_span b);
static int tag_wide(u8 tag);
static int pair_wide(const dirstring_atv* pa, const dirstring_atv* pb);
static int atv_maybe_equal(wired_span a, wired_span b);
static int set_has_maybe(wired_span set, wired_span x);
static int set_covers(wired_span a, wired_span b);
static int rdn_maybe_equal(wired_span a, wired_span b);
static int parallel_step(
    derseq* ca, derseq* cb, dirstring_elem_eq elem_eq, int* done);
static int parallel_seq_equal(
    wired_span a, wired_span b, dirstring_elem_eq elem_eq);
static int prefix_pair(derseq* ca, derseq* cb, dirstring_elem_eq elem_eq);
static int prefix_step(
    derseq* ca, derseq* cb, dirstring_elem_eq elem_eq, int* done);
static int prefix_seq_equal(
    wired_span a, wired_span b, dirstring_elem_eq elem_eq);
static int rdn_ci_equal(wired_span a, wired_span b);
static int name_pair_content(
    wired_span a, wired_span b, wired_span* seq_a, wired_span* seq_b);

/* AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY }. View the type
 * OID, the value tag and the value TLV's content octets. */
static int atv_parts(wired_span atv, dirstring_atv* p) {
  derseq c;
  derseq_init(&c, atv);
  if (!derseq_next_tagged(&c, DER_OID, &p->oid)) {
    return 0;
  }
  return derseq_next(&c, &p->tag, &p->val);
}

/* View both elements' parts; 1 if both are well-formed and of the same
 * attribute type. */
static int atv_pair(
    wired_span a, wired_span b, dirstring_atv* pa, dirstring_atv* pb) {
  if (!atv_parts(a, pa)) {
    return 0;
  }
  if (!atv_parts(b, pb)) {
    return 0;
  }
  return der_oid_equal(pa->oid, pb->oid);
}

/* Two AttributeTypeAndValue elements: same type OID, dirstring-ci-equal
 * value. */
static int atv_ci_equal(wired_span a, wired_span b) {
  dirstring_atv pa, pb;
  if (!atv_pair(a, b, &pa, &pb)) {
    return 0;
  }
  return x509_dirstring_ci_equal(pa.val, pb.val);
}

static int tag_wide(u8 tag) { return tag == DIRSTRING_TAG_BMP; }

static int pair_wide(const dirstring_atv* pa, const dirstring_atv* pb) {
  return tag_wide(pa->tag) || tag_wide(pb->tag);
}

/* RFC 4518 2.1 transcodes every arm to Unicode before comparing, which this
 * SDK does not do for multi-octet code units: such a value is undecided. */
static int atv_maybe_equal(wired_span a, wired_span b) {
  dirstring_atv pa, pb;
  if (!atv_pair(a, b, &pa, &pb)) {
    return 0;
  }
  return pair_wide(&pa, &pb) || x509_dirstring_maybe_equal(pa.val, pb.val);
}

static int parallel_step(
    derseq* ca, derseq* cb, dirstring_elem_eq elem_eq, int* done) {
  u8         ta, tb;
  wired_span va, vb;
  int        ok_a = derseq_next(ca, &ta, &va);
  int        ok_b = derseq_next(cb, &tb, &vb);
  if (ok_a != ok_b) {
    return 0;
  }
  *done = !ok_a;
  return *done || elem_eq(va, vb);
}

/* Walk two SEQUENCE-OF-shaped content spans in lockstep, requiring the same
 * element count and elem_eq to hold on every pair (in encoded order). */
static int parallel_seq_equal(
    wired_span a, wired_span b, dirstring_elem_eq elem_eq) {
  derseq ca, cb;
  int    done = 0;
  derseq_init(&ca, a);
  derseq_init(&cb, b);
  while (!done) {
    if (!parallel_step(&ca, &cb, elem_eq, &done)) {
      return 0;
    }
  }
  return 1;
}

/* One pair of a prefix walk: both cursors must yield an element and the pair
 * must satisfy elem_eq; a short b (or a malformed element) rejects. */
static int prefix_pair(derseq* ca, derseq* cb, dirstring_elem_eq elem_eq) {
  u8         ta, tb;
  wired_span va, vb;
  if (!derseq_next(ca, &ta, &va)) {
    return 0;
  }
  if (!derseq_next(cb, &tb, &vb)) {
    return 0;
  }
  return elem_eq(va, vb);
}

/* One step of a prefix walk: a exhausted means the prefix is satisfied
 * (*done); otherwise compare the next pair. */
static int prefix_step(
    derseq* ca, derseq* cb, dirstring_elem_eq elem_eq, int* done) {
  if (ca->off >= ca->len) {
    *done = 1;
    return 1;
  }
  return prefix_pair(ca, cb, elem_eq);
}

/* Walk two SEQUENCE-OF-shaped content spans in lockstep until a runs out,
 * requiring elem_eq on every pair up to there (b may be longer). */
static int prefix_seq_equal(
    wired_span a, wired_span b, dirstring_elem_eq elem_eq) {
  derseq ca, cb;
  int    done = 0;
  derseq_init(&ca, a);
  derseq_init(&cb, b);
  while (!done) {
    if (!prefix_step(&ca, &cb, elem_eq, &done)) {
      return 0;
    }
  }
  return 1;
}

/* Two RDNs (SET OF AttributeTypeAndValue): same element count, each pair
 * (in encoded order) atv-ci-equal. See dirstring.h on why encoded order is
 * required rather than unordered SET matching. */
static int rdn_ci_equal(wired_span a, wired_span b) {
  return parallel_seq_equal(a, b, atv_ci_equal);
}

/* Some ATV of the RDN SET is atv-maybe-equal to x. */
static int set_has_maybe(wired_span set, wired_span x) {
  derseq     c;
  u8         tag;
  wired_span v;
  derseq_init(&c, set);
  while (derseq_next(&c, &tag, &v)) {
    if (atv_maybe_equal(x, v)) {
      return 1;
    }
  }
  return 0;
}

/* Every ATV of SET a has an atv-maybe-equal partner in SET b. */
static int set_covers(wired_span a, wired_span b) {
  derseq     c;
  u8         tag;
  wired_span v;
  derseq_init(&c, a);
  while (derseq_next(&c, &tag, &v)) {
    if (!set_has_maybe(b, v)) {
      return 0;
    }
  }
  return 1;
}

/* X.501: an RDN is a SET, so its ATVs match in any order: each side's
 * ATVs all have a partner on the other side (a partner matched twice only
 * over-matches, the fail-closed direction for an exclusion). */
static int rdn_maybe_equal(wired_span a, wired_span b) {
  return set_covers(a, b) && set_covers(b, a);
}

/* View both Names' content octets (SEQUENCE OF RDN); 0 if either is
 * malformed. */
static int name_pair_content(
    wired_span a, wired_span b, wired_span* seq_a, wired_span* seq_b) {
  if (!der_seq(a, seq_a)) {
    return 0;
  }
  return der_seq(b, seq_b);
}

int x509_dn_equal_ci(wired_span a, wired_span b) {
  wired_span seq_a, seq_b;
  if (!name_pair_content(a, b, &seq_a, &seq_b)) {
    return 0;
  }
  return parallel_seq_equal(seq_a, seq_b, rdn_ci_equal);
}

int x509_dn_prefix_ci(wired_span base, wired_span name) {
  wired_span seq_b, seq_n;
  if (!name_pair_content(base, name, &seq_b, &seq_n)) {
    return 0;
  }
  return prefix_seq_equal(seq_b, seq_n, rdn_ci_equal);
}

int x509_dn_prefix_maybe(wired_span base, wired_span name) {
  wired_span seq_b, seq_n;
  if (!name_pair_content(base, name, &seq_b, &seq_n)) {
    return 1;
  }
  return prefix_seq_equal(seq_b, seq_n, rdn_maybe_equal);
}
