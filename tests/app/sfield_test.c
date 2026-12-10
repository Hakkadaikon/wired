#include "app/http3/core/sfield/sfield.h"

#include "test.h"

/* @file
 * RFC 8941 Structured Fields subset tests: sf-list of sf-strings parse
 * (SS3.1 / SS3.3.3) and sf-string serialize (SS4.1.6).
 */

static int sfield_bytes_eq(const u8* p, const char* s, usz n) {
  for (usz i = 0; i < n; i++) {
    if (p[i] != (u8)s[i]) {
      return 0;
    }
  }
  return 1;
}

static int sfield_obuf_is(const wired_obuf* out, const char* s, usz n) {
  return out->len == n && sfield_bytes_eq(out->p, s, n);
}

static wired_span sfield_span(const char* s, usz n) {
  return wired_span_of((const u8*)s, n);
}

static void test_sfield_single_item(void) {
  sfield_iter it;
  u8          buf[16];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  sfield_iter_init(&it, sfield_span("\"foo\"", 5));
  CHECK(sfield_next_string(&it, &out) == 1);
  CHECK(sfield_obuf_is(&out, "foo", 3));
  CHECK(sfield_next_string(&it, &out) == 0);
}

static void test_sfield_multiple_items_in_order(void) {
  sfield_iter it;
  u8          b1[16], b2[16];
  wired_obuf  o1 = obuf_of(b1, sizeof b1);
  wired_obuf  o2 = obuf_of(b2, sizeof b2);

  sfield_iter_init(&it, sfield_span("\"foo\", \"bar\"", 12));
  CHECK(sfield_next_string(&it, &o1) == 1);
  CHECK(sfield_obuf_is(&o1, "foo", 3));
  CHECK(sfield_next_string(&it, &o2) == 1);
  CHECK(sfield_obuf_is(&o2, "bar", 3));
  CHECK(sfield_next_string(&it, &o2) == 0);
}

static void test_sfield_comma_and_space_inside_quotes(void) {
  sfield_iter it;
  u8          buf[16];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  sfield_iter_init(&it, sfield_span("\"a, b\"", 6));
  CHECK(sfield_next_string(&it, &out) == 1);
  CHECK(sfield_obuf_is(&out, "a, b", 4));
  CHECK(sfield_next_string(&it, &out) == 0);
}

static void test_sfield_escaped_quote_and_backslash(void) {
  sfield_iter it;
  u8          b1[16], b2[16];
  wired_obuf  o1 = obuf_of(b1, sizeof b1);
  wired_obuf  o2 = obuf_of(b2, sizeof b2);

  /* raw input: "a\"b", "a\\b" */
  sfield_iter_init(&it, sfield_span("\"a\\\"b\", \"a\\\\b\"", 14));
  CHECK(sfield_next_string(&it, &o1) == 1);
  CHECK(sfield_obuf_is(&o1, "a\"b", 3));
  CHECK(sfield_next_string(&it, &o2) == 1);
  CHECK(sfield_obuf_is(&o2, "a\\b", 3));
}

static void test_sfield_empty_and_ws_only_input_yields_no_items(void) {
  sfield_iter it;
  u8          buf[8];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  sfield_iter_init(&it, wired_span_of(0, 0));
  CHECK(sfield_next_string(&it, &out) == 0);

  sfield_iter_init(&it, sfield_span("   ", 3));
  CHECK(sfield_next_string(&it, &out) == 0);
}

static void test_sfield_bare_token_is_error(void) {
  sfield_iter it;
  u8          buf[8];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  sfield_iter_init(&it, sfield_span("foo", 3));
  CHECK(sfield_next_string(&it, &out) == -1);
}

static void test_sfield_bare_integer_is_error(void) {
  sfield_iter it;
  u8          buf[8];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  sfield_iter_init(&it, sfield_span("123", 3));
  CHECK(sfield_next_string(&it, &out) == -1);
}

static void test_sfield_bad_escape_is_error(void) {
  sfield_iter it;
  u8          buf[8];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  /* raw input: "a\x" -- only \" and \\ are valid (RFC 8941 SS3.3.3) */
  sfield_iter_init(&it, sfield_span("\"a\\x\"", 5));
  CHECK(sfield_next_string(&it, &out) == -1);
}

static void test_sfield_missing_close_quote_is_error(void) {
  sfield_iter it;
  u8          buf[8];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  sfield_iter_init(&it, sfield_span("\"foo", 4));
  CHECK(sfield_next_string(&it, &out) == -1);
}

static void test_sfield_parameters_are_skipped(void) {
  sfield_iter it;
  u8          b1[16], b2[16];
  wired_obuf  o1 = obuf_of(b1, sizeof b1);
  wired_obuf  o2 = obuf_of(b2, sizeof b2);

  sfield_iter_init(&it, sfield_span("\"foo\";q=1, \"bar\"", 16));
  CHECK(sfield_next_string(&it, &o1) == 1);
  CHECK(sfield_obuf_is(&o1, "foo", 3));
  CHECK(sfield_next_string(&it, &o2) == 1);
  CHECK(sfield_obuf_is(&o2, "bar", 3));
  CHECK(sfield_next_string(&it, &o2) == 0);
}

static void test_sfield_encode_parse_roundtrip(void) {
  u8          enc[16];
  usz         len;
  sfield_iter it;
  u8          buf[16];
  wired_obuf  out = obuf_of(buf, sizeof buf);

  len = sfield_string_encode(enc, sizeof enc, sfield_span("foo", 3));
  CHECK(len == 5);
  CHECK(sfield_bytes_eq(enc, "\"foo\"", 5));

  sfield_iter_init(&it, wired_span_of(enc, len));
  CHECK(sfield_next_string(&it, &out) == 1);
  CHECK(sfield_obuf_is(&out, "foo", 3));
}

static void test_sfield_encode_escapes_quote_and_backslash(void) {
  u8  enc[16];
  usz len;

  len = sfield_string_encode(enc, sizeof enc, sfield_span("a\"b", 3));
  CHECK(len == 6);
  CHECK(sfield_bytes_eq(enc, "\"a\\\"b\"", 6));

  len = sfield_string_encode(enc, sizeof enc, sfield_span("a\\b", 3));
  CHECK(len == 6);
  CHECK(sfield_bytes_eq(enc, "\"a\\\\b\"", 6));
}

static void test_sfield_encode_too_small_or_control_returns_zero(void) {
  u8 enc[16];

  /* "foo" needs 5 bytes incl. quotes; cap 4 must fail */
  CHECK(sfield_string_encode(enc, 4, sfield_span("foo", 3)) == 0);
  /* 0x01 and 0x7f are outside %x20-7E (RFC 8941 SS3.3.3) */
  CHECK(sfield_string_encode(enc, sizeof enc, sfield_span("a\x01", 2)) == 0);
  CHECK(sfield_string_encode(enc, sizeof enc, sfield_span("a\x7f", 2)) == 0);
}

/* Pinning: [STRUCTURED-FIELDS] parsing-safety considerations (RFC 8941)
 * applied to sf-list parsing of priority parameters -- an unescaped control
 * byte, a bad escape sequence, or a missing closing DQUOTE inside an
 * sf-string must all be rejected rather than silently truncated or accepted
 * (V-0485). */
static void test_sfield_next_string_malformed_rejected(void) {
  sfield_iter it;
  u8          buf[16];

  /* 0x01 is outside the printable %x20-7E range. */
  sfield_iter_init(
      &it, sfield_span(
               "\"a\x01"
               "b\"",
               4));
  wired_obuf out1 = obuf_of(buf, sizeof buf);
  CHECK(sfield_next_string(&it, &out1) == -1);

  /* backslash followed by neither DQUOTE nor backslash is a bad escape. */
  sfield_iter_init(&it, sfield_span("\"a\\nb\"", 6));
  wired_obuf out2 = obuf_of(buf, sizeof buf);
  CHECK(sfield_next_string(&it, &out2) == -1);

  /* missing closing DQUOTE. */
  sfield_iter_init(&it, sfield_span("\"abc", 4));
  wired_obuf out3 = obuf_of(buf, sizeof buf);
  CHECK(sfield_next_string(&it, &out3) == -1);
}

/* RFC 8941 4.2.5: a String longer than the caller's buffer is refused,
 * whether the overflowing byte is literal or escaped. */
static void test_sfield_next_string_out_full(void) {
  sfield_iter it;
  u8          buf[8]; /* only 1 byte offered: the rest catches an overrun */
  wired_obuf  out = obuf_of(buf, 1);
  sfield_iter_init(&it, sfield_span("\"ab\"", 4));
  CHECK(sfield_next_string(&it, &out) == -1);
  out = obuf_of(buf, 1);
  sfield_iter_init(&it, sfield_span("\"a\\\"\"", 5));
  CHECK(sfield_next_string(&it, &out) == -1);
}

/* Walk the whole list in, each member into a fresh 256-byte buffer (the
 * request's wt_avail size), and render the outcome as "m1|m2|$" (end) or
 * "m1|!" (-1); 1 iff that rendering equals want. */
static int sfield_walk_is(const char* in, const char* want) {
  sfield_iter it;
  u8          buf[256], log[256];
  usz         at = 0;
  int         r;
  sfield_iter_init(&it, sfield_span(in, wired_cstr_len(in)));
  for (;;) {
    wired_obuf out = obuf_of(buf, sizeof buf);
    r              = sfield_next_string(&it, &out);
    if (r != 1) {
      break;
    }
    if (out.len + 2 > sizeof log - at) {
      return 0; /* room for this member, its '|' and the final mark */
    }
    bytes_memcpy(log + at, buf, out.len);
    at += out.len;
    log[at++] = '|';
  }
  log[at++] = r == 0 ? '$' : '!';
  return at == wired_cstr_len(want) && sfield_bytes_eq(log, want, at);
}

/* RFC 9651 3.3.7: a Date parameter value, incl. the section's example and
 * the year-1 / year-9999 bounds. */
static void test_sfield_param_date(void) {
  CHECK(sfield_walk_is("\"foo\";d=@1659578233, \"bar\"", "foo|bar|$"));
  CHECK(sfield_walk_is("\"a\";d=@-62135596800", "a|$"));
  CHECK(sfield_walk_is("\"a\";d=@253402214400", "a|$"));
}

/* RFC 9651 4.2.9: a Date is "@" then an Integer (no decimal, 15 digits). */
static void test_sfield_param_date_malformed(void) {
  CHECK(sfield_walk_is("\"a\";d=@1.5", "!"));
  CHECK(sfield_walk_is("\"a\";d=@", "!"));
  CHECK(sfield_walk_is("\"a\";d=@1234567890123456", "!"));
}

/* RFC 9651 3.3.8 example, plus "," ";" and %22 inside a Display String. */
static void test_sfield_param_display_string(void) {
  CHECK(sfield_walk_is(
      "\"a\";t=%\"This is intended for display to %c3%bcsers.\"", "a|$"));
  CHECK(sfield_walk_is("\"a\";t=%\"x,y\", \"b\"", "a|b|$"));
  CHECK(sfield_walk_is("\"a\";t=%\"x;y\"", "a|$"));
  CHECK(sfield_walk_is("\"a\";t=%\"q%22q\"", "a|$"));
  /* U+1F600, a 4-byte sequence */
  CHECK(sfield_walk_is("\"a\";t=%\"%f0%9f%98%80\"", "a|$"));
}

/* RFC 9651 4.2.10: lowercase hex only, two digits, no raw control/non-ASCII
 * byte, valid UTF-8 after decoding, a closing DQUOTE. */
static void test_sfield_param_display_string_malformed(void) {
  CHECK(sfield_walk_is("\"a\";t=%\"%C3%BC\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"%zz\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"%c\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"%", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"\x01\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"\xc3\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"%c3%28\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"%80\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"%f0%9f%98\"", "!"));
  CHECK(sfield_walk_is("\"a\";t=%\"abc", "!"));
  /* a literal byte while a %-encoded sequence is pending */
  CHECK(sfield_walk_is("\"a\";t=%\"%c3a\"", "!"));
}

/* A Date or Display String is a parameter value only here: as a list
 * member it is not an sf-string. */
static void test_sfield_member_new_types_rejected(void) {
  CHECK(sfield_walk_is("\"a\", @1", "a|!"));
  CHECK(sfield_walk_is("%\"a\"", "!"));
}

/* RFC 9651 4.2.1 / 4.2.3.2: uppercase key, empty value, trailing comma. */
static void test_sfield_list_syntax_strict(void) {
  CHECK(sfield_walk_is("\"a\";Q=1", "!"));
  CHECK(sfield_walk_is("\"a\";q=", "!"));
  CHECK(sfield_walk_is("\"a\",", "!"));
}

/* RFC 9651 4.2 step 2 discards leading SP only, so a leading HTAB reaches
 * the list parser and is not an sf-string; between members and before the
 * end HTAB is OWS (4.2.1 steps 2.2 and 2.5). */
static void test_sfield_leading_htab_is_error(void) {
  CHECK(sfield_walk_is("\t\"a\"", "!"));
  CHECK(sfield_walk_is(" \t\"a\"", "!"));
  CHECK(sfield_walk_is("\t", "!"));
  CHECK(sfield_walk_is("  \"a\"", "a|$"));
  CHECK(sfield_walk_is("\"a\"\t,\t\"b\"\t", "a|b|$"));
}

/* RFC 9218's Priority stays RFC 8941: no Date / Display String. */
static void test_sfield_dict_rejects_9651_types(void) {
  sfield_iter it;
  wired_span  k;
  sfield_item v;
  sfield_iter_init(&it, sfield_span("u=@1", 4));
  CHECK(sfield_dict_next(&it, &k, &v) == -1);
  sfield_iter_init(&it, sfield_span("u=1;d=%\"x\"", 10));
  CHECK(sfield_dict_next(&it, &k, &v) == -1);
}

void test_sfield(void) {
  test_sfield_param_date();
  test_sfield_param_date_malformed();
  test_sfield_param_display_string();
  test_sfield_param_display_string_malformed();
  test_sfield_member_new_types_rejected();
  test_sfield_list_syntax_strict();
  test_sfield_leading_htab_is_error();
  test_sfield_dict_rejects_9651_types();
  test_sfield_next_string_out_full();
  test_sfield_single_item();
  test_sfield_multiple_items_in_order();
  test_sfield_comma_and_space_inside_quotes();
  test_sfield_escaped_quote_and_backslash();
  test_sfield_empty_and_ws_only_input_yields_no_items();
  test_sfield_bare_token_is_error();
  test_sfield_bare_integer_is_error();
  test_sfield_bad_escape_is_error();
  test_sfield_missing_close_quote_is_error();
  test_sfield_parameters_are_skipped();
  test_sfield_encode_parse_roundtrip();
  test_sfield_encode_escapes_quote_and_backslash();
  test_sfield_encode_too_small_or_control_returns_zero();
  test_sfield_next_string_malformed_rejected();
}
