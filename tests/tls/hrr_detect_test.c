#include "tls/handshake/core/hrr/hrr_detect.h"

#include "test.h"
#include "tls/handshake/core/hrr/hrr_build.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/roles/shbuild/shbuild.h"

/* RFC 9846 4.2.4: a built HRR is recognised by its random sentinel. */
static void test_hrr_detect_true(void) {
  u8         out[256];
  wired_obuf ob = obuf_of(out, sizeof out);
  CHECK(
      hrr_build(
          TLS_AES128_GCM_SHA256, GROUP_X25519, wired_span_of(0, 0),
          wired_span_of(0, 0), &ob) == 1);
  CHECK(hrr_is_hello_retry(out, ob.len) == 1);
}

/* An ordinary ServerHello (non-sentinel random) is not an HRR. */
static void test_hrr_detect_false(void) {
  u8               random[32], pub[32], out[256];
  shbuild_group_in in;
  wired_obuf       ob = obuf_of(out, sizeof out);
  for (int i = 0; i < 32; i++) {
    random[i] = (u8)i;
    pub[i]    = (u8)(0x40 + i);
  }
  in = (shbuild_group_in){
      random, wired_span_of((void*)0, 0), 0x1301, pub, 0, GROUP_X25519, 32};
  CHECK(shbuild_server_hello_group(&in, &ob) == 1);
  CHECK(hrr_is_hello_retry(out, ob.len) == 0);
}

/* A message too short to hold the random returns 0, not a read overrun. */
static void test_hrr_detect_truncated(void) {
  u8 buf[10] = {0x02};
  CHECK(hrr_is_hello_retry(buf, 10) == 0);
  CHECK(hrr_is_hello_retry(buf, 0) == 0);
}

void test_hrr_detect(void) {
  test_hrr_detect_true();
  test_hrr_detect_false();
  test_hrr_detect_truncated();
}
