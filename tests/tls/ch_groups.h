#ifndef TESTS_CH_GROUPS_H
#define TESTS_CH_GROUPS_H

#include "common/bytes/util/be.h"
#include "tls/handshake/core/tls/handshake.h"

/* Offsets in a tls_client_hello / tls_client_hello_group ClientHello:
 * header 4 + version/random 34 + empty session_id 1 + cipher_suites 2+2 +
 * compression 1+1 puts the extensions length at 45; supported_versions
 * (type 2, len 2, list 1+2 = 7 bytes) puts supported_groups at 54. */
#define TEST_CH_EXTS_LEN_OFF 45
#define TEST_CH_GROUPS_OFF 54

/* Test helper, RFC 9846 4.3.7: widen that ClientHello's single-entry
 * supported_groups to [g0, g1] (two bytes inserted after its entry),
 * patching the extension, extensions-block and handshake lengths. Every
 * later extension, key_share included, moves 2 bytes on. The caller's
 * buffer must hold n + 2 bytes. Returns the new length. */
static inline usz test_ch_two_groups(u8* ch, usz n, u16 g0, u16 g1) {
  for (usz i = n; i-- > TEST_CH_GROUPS_OFF + 8;) {
    ch[i + 2] = ch[i];
  }
  be_put_be16(ch + TEST_CH_GROUPS_OFF + 2, 6);
  be_put_be16(ch + TEST_CH_GROUPS_OFF + 4, 4);
  be_put_be16(ch + TEST_CH_GROUPS_OFF + 6, g0);
  be_put_be16(ch + TEST_CH_GROUPS_OFF + 8, g1);
  be_put_be16(
      ch + TEST_CH_EXTS_LEN_OFF,
      (u16)(be_get_be16(ch + TEST_CH_EXTS_LEN_OFF) + 2));
  hs_finish(ch, n + 2);
  return n + 2;
}

#endif
