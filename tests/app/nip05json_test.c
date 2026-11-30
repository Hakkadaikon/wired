#include "app/nostr/nip05/nip05json.h"

#include "common/bytes/text/text.h"
#include "test.h"

/* NIP-05 names lookup: the JSON rows of the former Go NIP-05 helper's
 * tests (ok, root name, wrong pubkey, missing name, uppercase hex, bad
 * json, non-string neighbours, requested value not a string). */

#define N05T_PUB \
  "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

static u8 n05t_buf[512];

static int n05t_get(const char* json, const char* name, wired_span* v) {
  return nip05json_lookup(
      wired_span_cstr(json), wired_span_cstr(name), n05t_buf, sizeof n05t_buf,
      v);
}

/* 1 when names[name] is exactly want. */
static int n05t_is(const char* json, const char* name, const char* want) {
  wired_span v = {0, 0};
  return n05t_get(json, name, &v) == 1 && wired_span_eq_cstr(v, want);
}

static int n05t_rc(const char* json, const char* name) {
  wired_span v = {0, 0};
  return n05t_get(json, name, &v);
}

static void test_nip05json_found(void) {
  const char* ok =
      "{\"names\":{\"bob\":\"" N05T_PUB "\",\"_\":\"" N05T_PUB "\"}}";
  CHECK(n05t_is(ok, "bob", N05T_PUB));
  CHECK(n05t_is(ok, "_", N05T_PUB)); /* root name */
  CHECK(n05t_rc(ok, "carol") == 0);  /* missing name */
  CHECK(n05t_is(
      " {\"relays\":{\"x\":[\"wss://r\"]},\"names\" : "
      "{ \"x\" : 123 , \"bob\" : \"" N05T_PUB "\" } } \n",
      "bob", N05T_PUB)); /* other names may be non-strings */
  CHECK(n05t_is("{\"names\":{\"\\u0062ob\":\"k\"}}", "bob", "k"));
  /* duplicate key: the last wins, as Go's encoding/json (nip05d) */
  CHECK(n05t_is("{\"names\":{\"bob\":\"a\",\"bob\":\"b\"}}", "bob", "b"));
  CHECK(n05t_rc("{\"names\":{\"bob\":\"a\"},\"names\":{}}", "bob") == 0);
  CHECK(n05t_rc("{}", "bob") == 0);
  CHECK(n05t_rc("{\"names\":{}}", "bob") == 0);
  CHECK(n05t_rc("{\"names\":{\"bobby\":\"k\"}}", "bob") == 0);
}

/* Members the lookup does not need may hold any RFC 8259 value. */
static void test_nip05json_other_values(void) {
  const char* ok[] = {
      "{\"v\":1.5,\"names\":{\"bob\":\"k\"}}",
      "{\"v\":1e3,\"names\":{\"x\":-2,\"bob\":\"k\"}}",
      "{\"names\":{\"x\":-1,\"bob\":\"k\",\"y\":0.25E-7}}",
      "{\"v\":[-0,2E+2,{\"w\":[true,null,3.0]}],\"names\":{\"bob\":\"k\"}}",
      "{\"a\":[[[[[[[[1]]]]]]]],\"names\":{\"bob\":\"k\"}}", /* nesting 8 */
  };
  for (usz i = 0; i < sizeof ok / sizeof ok[0]; i++) {
    CHECK(n05t_is(ok[i], "bob", "k"));
  }
}

static void test_nip05json_value_kept_verbatim(void) {
  /* the uppercase hex row: the lookup returns it, the caller's compare
   * fails it */
  wired_span v = {0, 0};
  CHECK(n05t_get("{\"names\":{\"bob\":\"ABC\"}}", "bob", &v) == 1);
  CHECK(wired_span_eq_cstr(v, "ABC"));
}

static void test_nip05json_malformed(void) {
  const char* bad[] = {
      "{\"names\":[]}",            /* bad json */
      "{\"names\":{\"bob\":123}}", /* requested value not a string */
      "{\"names\":{\"bob\":null}}",
      "{\"names\":null}",
      "[]",
      "",
      "{\"names\":{\"bob\":\"k\"}",   /* unclosed */
      "{\"names\":{\"bob\":\"k\"}}x", /* trailing bytes */
      "{\"names\":{\"bob\":\"k\",}}", /* trailing comma */
      "{\"names\":{\"x\":-}}",        /* numbers must end in a digit */
      "{\"names\":{\"x\":1.}}",
      "{\"names\":{\"x\":1e}}",
      "{\"names\":{\"x\":+1}}", /* and start with '-' or a digit */
      "{\"names\":{\"x\":.5}}",
      "{\"names\":{\"x\":tru}}",
      "{\"v\":\"\xff\",\"names\":{}}", /* invalid UTF-8 stays strict */
      "{\"v\":\"a\nb\",\"names\":{}}", /* raw control byte */
      "{\"names\":{\"bob\" \"k\"}}",
      "{\"a\":[[[[[[[[[1]]]]]]]]],\"names\":{}}", /* nesting 9 */
  };
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    CHECK(n05t_rc(bad[i], "bob") == -1);
  }
}

static void test_nip05json_buf_cap(void) {
  const char* j = "{\"names\":{\"bob\":\"" N05T_PUB "\"}}";
  wired_span  v = {0, 0};
  usz         n = wired_cstr_len(j);
  CHECK(
      nip05json_lookup(
          wired_span_cstr(j), wired_span_cstr("bob"), n05t_buf, n, &v) == 1);
  CHECK(
      nip05json_lookup(
          wired_span_cstr(j), wired_span_cstr("bob"), n05t_buf, 64, &v) ==
      1); /* exactly the value */
  CHECK(
      nip05json_lookup(
          wired_span_cstr(j), wired_span_cstr("bob"), n05t_buf, 63, &v) == -1);
}

void test_nip05json(void) {
  test_nip05json_found();
  test_nip05json_other_values();
  test_nip05json_value_kept_verbatim();
  test_nip05json_malformed();
  test_nip05json_buf_cap();
}
