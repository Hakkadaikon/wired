#include "test.h"

/* draft-ietf-webtrans-http3-17 7.1: each SETTINGS id a client may send maps
 * to the draft generation it announces; anything else is not a version id. */
static void test_wtver_seen_bit_codepoints(void) {
  CHECK(wtver_seen_bit(0x20b8933b) == WTVER_SEEN_D17);
  CHECK(wtver_seen_bit(0x2c7cf000) == WTVER_SEEN_D16);
  CHECK(wtver_seen_bit(0x2b603742) == WTVER_SEEN_D07);
  CHECK(wtver_seen_bit(0xc671706a) == WTVER_SEEN_D07);
  CHECK(wtver_seen_bit(0x2c7cf001) == 0);
  CHECK(wtver_seen_bit(0x33) == 0);
  CHECK(wtver_seen_bit(0) == 0);
}

/* draft-ietf-webtrans-http3-17 7.1: -17 codepoint wins, otherwise the
 * highest draft seen, otherwise -17 -- every OR of seen bits 0..7. */
static void test_wtver_select_table(void) {
  CHECK(wtver_select(0) == WTVER_D17);
  CHECK(wtver_select(4) == WTVER_D07);
  CHECK(wtver_select(2) == WTVER_D16);
  CHECK(wtver_select(6) == WTVER_D16);
  CHECK(wtver_select(1) == WTVER_D17);
  CHECK(wtver_select(3) == WTVER_D17);
  CHECK(wtver_select(5) == WTVER_D17);
  CHECK(wtver_select(7) == WTVER_D17);
}

/* draft-ietf-webtrans-http3-17 4.3 H3_FRAME_UNEXPECTED vs -16 4.3
 * H3_FRAME_ERROR for a misplaced WT_STREAM type. */
static void test_wtver_signal_error_by_draft(void) {
  CHECK(wtver_signal_error(WTVER_UNSET) == 0x0105);
  CHECK(wtver_signal_error(WTVER_D07) == 0x0106);
  CHECK(wtver_signal_error(WTVER_D16) == 0x0106);
  CHECK(wtver_signal_error(WTVER_D17) == 0x0105);
}

void test_wtver(void) {
  test_wtver_seen_bit_codepoints();
  test_wtver_select_table();
  test_wtver_signal_error_by_draft();
}
