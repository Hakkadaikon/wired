#include "test.h"

/* RFC 9002 7.7: interval = (srtt * packet_size / cwnd) / N, N = 5/4. */
static void test_pacing_interval(void) {
  /* 4*1200*8000 / (5*24000) = 38400000/120000 = 320 */
  CHECK(pacing_interval(8000, 24000, 1200) == 320);
}

/* cwnd 0 returns 0 (avoid divide-by-zero, send now). */
static void test_pacing_zero_cwnd(void) {
  CHECK(pacing_interval(8000, 0, 1200) == 0);
}

/* srtt 0 yields 0 interval. */
static void test_pacing_zero_srtt(void) {
  CHECK(pacing_interval(0, 24000, 1200) == 0);
}

void test_pacing(void) {
  test_pacing_interval();
  test_pacing_zero_cwnd();
  test_pacing_zero_srtt();
}
