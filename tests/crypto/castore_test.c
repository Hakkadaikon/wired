#include "crypto/pki/trust/castore/castore.h"

#include "castore_golden.h"
#include "common/bytes/util/bytes.h"
#include "crypto/pki/trust/castore/pathvalidate.h"
#include "test.h"

static wired_span cst_root_span(void) {
  return wired_span_of(castore_root_der, sizeof(castore_root_der));
}

/* 1 if the lone leaf (issuer CN=Test Root CA) validates against s. */
static int cst_leaf_ok(const castore* s) {
  wired_span certs[1] = {
      wired_span_of(castore_leaf_der, sizeof(castore_leaf_der))};
  return castore_validate_chain(s, certs, 1, 0);
}

static void test_init_is_empty(void) {
  castore       s;
  castore_entry roots[2];
  castore_init(&s, roots, 2);
  CHECK(cst_leaf_ok(&s) == 0);
}

static void test_add_then_find_by_leaf_issuer(void) {
  castore       s;
  castore_entry roots[2];
  castore_init(&s, roots, 2);
  CHECK(castore_add(&s, cst_root_span()) == 1);
  CHECK(cst_leaf_ok(&s) == 1);
}

/* A store whose only subject (CN=leaf.example) is not the leaf's issuer
 * yields no anchor. */
static void test_find_unknown_subject_fails(void) {
  castore       s;
  castore_entry roots[2];
  castore_init(&s, roots, 2);
  CHECK(
      castore_add(
          &s, wired_span_of(castore_leaf_der, sizeof(castore_leaf_der))) == 1);
  CHECK(cst_leaf_ok(&s) == 0);
}

static void test_add_rejects_malformed(void) {
  castore       s;
  castore_entry roots[2];
  const u8      junk[] = {0x00, 0x01, 0x02};
  castore_init(&s, roots, 2);
  CHECK(castore_add(&s, wired_span_of(junk, sizeof(junk))) == 0);
}

/* Capacity is the caller array's: cap 2 admits two roots, refuses a third. */
static void test_add_full_store_fails(void) {
  castore       s;
  castore_entry roots[2];
  castore_init(&s, roots, 2);
  for (usz i = 0; i < 2; i++) {
    CHECK(castore_add(&s, cst_root_span()) == 1);
  }
  CHECK(castore_add(&s, cst_root_span()) == 0);
}

/* A real-trust-store-sized array (150 roots) registers and resolves. */
static void test_castore_cap(void) {
  castore       s;
  castore_entry roots[150];
  castore_init(&s, roots, 150);
  for (usz i = 0; i < 150; i++) {
    CHECK(castore_add(&s, cst_root_span()) == 1);
  }
  CHECK(cst_leaf_ok(&s) == 1);
}

/* RFC 5280 4.1.2.6: a registered root whose subject Name is not a SEQUENCE
 * (root[104] 0x30 -> 0x31; the outer Certificate still parses, so it is
 * accepted into the store) never matches an issuer. */
static void test_find_skips_root_without_subject(void) {
  castore       s;
  castore_entry roots[1];
  u8            bad[sizeof(castore_root_der)];
  bytes_memcpy(bad, castore_root_der, sizeof(bad));
  CHECK(bad[104] == 0x30);
  bad[104] = 0x31;
  castore_init(&s, roots, 1);
  CHECK(castore_add(&s, wired_span_of(bad, sizeof(bad))) == 1);
  CHECK(cst_leaf_ok(&s) == 0);
}

void test_castore(void) {
  test_find_skips_root_without_subject();
  test_init_is_empty();
  test_add_then_find_by_leaf_issuer();
  test_find_unknown_subject_fails();
  test_add_rejects_malformed();
  test_add_full_store_fails();
  test_castore_cap();
}
