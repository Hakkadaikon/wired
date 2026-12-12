#include "common/bytes/util/ct.h"
#include "common/bytes/util/num.h"
#include "crypto/pki/encoding/x509/dirstring_impl.h"

/* RFC 5280 7.1: names are compared with RFC 4518 string preparation and
 * caseIgnoreMatch (dirstring_prep.c). */

#define X509_DS_NE 0
#define X509_DS_EQ 1
#define X509_DS_UNDECIDED 2

/* Both values: tags, raw and prepared. */
typedef struct {
  u8          ta, tb;
  wired_span  a, b;
  x509_sp_buf pa, pb;
} x509_ds_pair;

static int x509_ds_prepared(const x509_ds_pair* p);
static int x509_ds_opaque(const x509_ds_pair* p);
static int x509_ds_undecided(const x509_ds_pair* p);

/* Indexed by the larger X509_SP_* outcome of the two values. */
static int (*const x509_ds_by_outcome[3])(const x509_ds_pair*) = {
    x509_ds_prepared,
    x509_ds_opaque,
    x509_ds_undecided,
};

static int x509_ds_prepared(const x509_ds_pair* p) {
  u32 diff = 0;
  if (p->pa.n != p->pb.n) {
    return X509_DS_NE;
  }
  for (usz i = 0; i < p->pa.n; i++) {
    diff |= p->pa.p[i] ^ p->pb.p[i];
  }
  return diff == 0;
}

static int x509_ds_same_bytes(const x509_ds_pair* p) {
  return p->a.n == p->b.n && ct_diffn(p->a.p, p->b.p, p->a.n) == 0;
}

/* A value this SDK does not decode matches only the same tag with the same
 * bytes. */
static int x509_ds_opaque(const x509_ds_pair* p) {
  int same = p->ta == p->tb && x509_ds_same_bytes(p);
  return same ? X509_DS_EQ : X509_DS_UNDECIDED;
}

/* RFC 4518 2.4 / malformed / too long: the preparation failed. */
static int x509_ds_undecided(const x509_ds_pair* p) {
  (void)p;
  return X509_DS_UNDECIDED;
}

static int x509_ds_cmp(u8 ta, wired_span a, u8 tb, wired_span b) {
  x509_ds_pair p;
  int          oa = x509_sp_prepare(ta, a, &p.pa);
  int          ob = x509_sp_prepare(tb, b, &p.pb);
  p.ta            = ta;
  p.tb            = tb;
  p.a             = a;
  p.b             = b;
  return x509_ds_by_outcome[u64_max((u64)oa, (u64)ob)](&p);
}

int x509_dirstring_ci_equal(u8 ta, wired_span a, u8 tb, wired_span b) {
  return x509_ds_cmp(ta, a, tb, b) == X509_DS_EQ;
}

int x509_dirstring_maybe_equal(u8 ta, wired_span a, u8 tb, wired_span b) {
  return x509_ds_cmp(ta, a, tb, b) != X509_DS_NE;
}
