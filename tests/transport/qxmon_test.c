#include "transport/qmux/mon/qxmon.h"

#include "test.h"

/* QMux abuse monitor thresholds (draft-ietf-quic-qmux-02 12.2): each
 * passes at its limit, trips at limit + 1, and resets with its window. */

static void test_qxmon_small_records(void) {
  qxmon m  = {0};
  int   ok = 1;
  for (int i = 0; i < QXMON_SMALL_REC_PER_S; i++) {
    ok &= qxmon_record(&m, QXMON_SMALL_REC_BYTES - 1, 10);
  }
  CHECK(ok == 1);
  CHECK(qxmon_record(&m, QXMON_SMALL_REC_BYTES, 999) == 1); /* not small */
  CHECK(qxmon_record(&m, 0, 999) == 0);
  CHECK(qxmon_record(&m, 1, 1010) == 1);
}

static void test_qxmon_padding(void) {
  qxmon m = {0};
  CHECK(qxmon_padding(&m, QXMON_PADDING_PER_S - 1, 0) == 1);
  CHECK(qxmon_padding(&m, 1, 999) == 1);
  CHECK(qxmon_padding(&m, 1, 999) == 0);
  CHECK(qxmon_padding(&m, QXMON_PADDING_PER_S, 1000) == 1);
}

static void test_qxmon_ping(void) {
  qxmon m  = {0};
  int   ok = 1;
  for (int i = 0; i < QXMON_PING_PER_10S; i++) {
    ok &= qxmon_ping(&m, 5);
  }
  CHECK(ok == 1);
  CHECK(qxmon_ping(&m, 10004) == 0);
  CHECK(qxmon_ping(&m, 10005) == 1);
}

static void test_qxmon_credit(void) {
  qxmon m  = {0};
  int   ok = 1;
  for (int i = 0; i < QXMON_TINY_CREDIT_PER_S; i++) {
    ok &= qxmon_credit(&m, QXMON_TINY_CREDIT_BYTES - 1, 0);
  }
  CHECK(ok == 1);
  CHECK(qxmon_credit(&m, QXMON_TINY_CREDIT_BYTES, 999) == 1); /* not tiny */
  CHECK(qxmon_credit(&m, 1, 999) == 0);
  CHECK(qxmon_credit(&m, 1, 1000) == 1);
}

void test_qxmon(void) {
  test_qxmon_small_records();
  test_qxmon_padding();
  test_qxmon_ping();
  test_qxmon_credit();
}
