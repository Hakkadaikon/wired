#include "app/http3/core/h3/settings_dup.h"

#include "app/http3/core/h3/frame.h"
#include "test.h"

/* Distinct identifiers are all accepted. */
static void test_settings_dup_distinct(void) {
  h3_settings_seen s;
  h3_settings_seen_init(&s);
  CHECK(h3_settings_mark(&s, 0x01) == 1);
  CHECK(h3_settings_mark(&s, 0x06) == 1);
  CHECK(h3_settings_mark(&s, 0x07) == 1);
}

/* A repeated identifier is rejected (H3_SETTINGS_ERROR). */
static void test_settings_dup_repeat(void) {
  h3_settings_seen s;
  h3_settings_seen_init(&s);
  CHECK(h3_settings_mark(&s, 0x06) == 1);
  CHECK(h3_settings_mark(&s, 0x06) == 0);
}

/* Marking past the capacity is accepted unchecked (an unknown setting must
 * never be refused, RFC 9114 7.2.4). */
static void test_settings_dup_full(void) {
  h3_settings_seen s;
  h3_settings_seen_init(&s);
  for (u64 i = 0; i < H3_SETTINGS_SEEN_MAX; i++) {
    CHECK(h3_settings_mark(&s, 0x100 + i) == 1);
  }
  CHECK(h3_settings_mark(&s, 0x999) == 1); /* full: accepted unchecked */
}

/* h3_settings_verdict over whole payloads (RFC 9114 7.1, 7.2.4,
 * 7.2.4.1): the first bad pair wins over a later cut. */
static void test_settings_verdict_table(void) {
  static const u8 bad_cut[] = {0x02, 0x00, 0x06}; /* HTTP/2 id, then cut */
  static const u8 cut[]     = {0x06, 0x40};       /* 2-byte value cut */
  static const u8 id_only[] = {0x06};
  static const u8 unknown[] = {0x21, 0x07, 0x3a, 0x01}; /* GREASE, unknown */
  static const struct {
    const u8* p;
    usz       n;
    u64       want;
  } t[] = {
      {bad_cut, sizeof bad_cut, H3_SETTINGS_ERROR},
      {cut, sizeof cut, H3_FRAME_ERROR},
      {id_only, sizeof id_only, H3_FRAME_ERROR},
      {unknown, sizeof unknown, 0},
      {0, 0, 0},
  };
  u8 many[2 * (H3_SETTINGS_SEEN_MAX + 1)];
  for (usz i = 0; i < sizeof t / sizeof t[0]; i++) {
    CHECK(h3_settings_verdict(wired_span_of(t[i].p, t[i].n)) == t[i].want);
  }
  for (usz i = 0; i < H3_SETTINGS_SEEN_MAX + 1; i++) {
    many[2 * i]     = (u8)(0x10 + i); /* 17 distinct one-byte ids */
    many[2 * i + 1] = 0;
  }
  CHECK(h3_settings_verdict(wired_span_of(many, sizeof many)) == 0);
}

void test_settings_dup(void) {
  test_settings_verdict_table();
  test_settings_dup_distinct();
  test_settings_dup_repeat();
  test_settings_dup_full();
}
