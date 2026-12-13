#ifndef TESTS_APP_MOQT_SETUP_FIXTURE_H
#define TESTS_APP_MOQT_SETUP_FIXTURE_H

/* A client's MoQT SETUP bytes, shared by the hub tests and the
 * MoQT-over-QMux tests. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* Raw client SETUP envelope: Type 0x2F00 (draft-19 1.4.1 varint: 2-byte,
 * AF 00) + 16-bit Length + Setup Options bytes. */
static usz mtctl_setup_msg(u8* buf, const u8* opts, usz opts_len) {
  buf[0] = 0xAF;
  buf[1] = 0x00;
  buf[2] = (u8)(opts_len >> 8);
  buf[3] = (u8)opts_len;
  for (usz i = 0; i < opts_len; i++) {
    buf[4 + i] = opts[i];
  }
  return 4 + opts_len;
}

/* Client uni control stream (draft-19 3.4, -22 6.3): the Stream Type
 * varint IS the SETUP message's own Type field (0x2F00), not a separate
 * one -- same one-varint-does-both shape as FETCH_HEADER (11.4.4). */
static usz mtctl_uni_ctl(u8* buf, const u8* opts, usz opts_len) {
  return mtctl_setup_msg(buf, opts, opts_len);
}

static wired_span mtctl_span(const u8* p, usz n) { return wired_span_of(p, n); }

#endif
