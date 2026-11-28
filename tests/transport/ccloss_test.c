#include "test.h"

/* RFC 9002 B.5: sent at or before recovery_start is in recovery, also
 * once the period was exited; no period before the first one (B.8). */
static void test_ccloss_in_recovery(void) {
  cc c;
  cc_init(&c);
  CHECK(cc_in_period(&c, 0) == 0);
  c.recovery_start = 100;
  CHECK(cc_in_period(&c, 50) == 1);
  CHECK(cc_in_period(&c, 100) == 1); /* boundary */
  CHECK(cc_in_period(&c, 101) == 0);
  c.in_recovery    = 1;
  c.recovery_start = 0;
  CHECK(cc_in_period(&c, 0) == 1);
}

void test_ccloss(void) { test_ccloss_in_recovery(); }
