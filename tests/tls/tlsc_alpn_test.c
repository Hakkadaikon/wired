#include "common/bytes/util/bytes.h"
#include "test.h"
#include "tls/ext/salpn/ch_ext.h"
#include "tls/handshake/core/tls/alpn.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 7301 3.1: tlsc_cfg.alpn offers a caller-chosen ProtocolNameList
 * (Task 4); tlsc_on_ee accepts only a reply among the offered names and
 * tlsc_alpn() exposes it. The wire-shape tests inspect the ClientHello
 * tlsc_start_seeded writes; the reply tests drive tlsc_on_ee directly
 * (no ServerHello/Certificate machinery: EncryptedExtensions does not
 * need them, and the seam is tlsc_impl.h's internal API). */

#define TLSCA_NOW 20270101000000ull

static tlsc       tlsca_c;
static u8         tlsca_out[512];
static wired_obuf tlsca_ob;

/* tlsc_start_seeded offering alpn, without asserting the result: the
 * negative cfg tests below expect it to fail. */
static int tlsca_start(wired_span alpn) {
  u8 seed[64];
  for (usz i = 0; i < 64; i++) {
    seed[i] = (u8)i;
  }
  tlsca_ob = (wired_obuf){tlsca_out, sizeof(tlsca_out), 0};
  return tlsc_start_seeded(
      &tlsca_c,
      &(tlsc_cfg){
          0, wired_span_of((const u8*)"nip05.test", 10), TLSCA_NOW, alpn},
      seed, &tlsca_ob);
}

/* Start tlsca_c offering alpn (empty: the default); force stage to
 * TLSC_WAIT_EE so the reply tests can feed EncryptedExtensions straight
 * away. trust is NULL: these tests never reach Certificate. */
static void tlsca_begin(wired_span alpn) {
  CHECK(tlsca_start(alpn));
  tlsca_c.stage = TLSC_WAIT_EE;
}

/* The ClientHello message tlsca_begin wrote (TLSREC_HDR, 5 bytes,
 * skipped). */
static wired_span tlsca_ch(void) {
  return wired_span_of(tlsca_out + 5, tlsca_ob.len - 5);
}

static void test_tlsc_alpn_default_on_wire(void) {
  static const u8 want[] = {0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  wired_span      data;
  tlsca_begin(wired_span_of(0, 0));
  CHECK(
      salpn_find_extension(tlsca_ch(), ALPN_TYPE, &data) &&
      bytes_span_eq(data, wired_span_of(want, sizeof(want))));
}

static void test_tlsc_alpn_custom_on_wire(void) {
  static const u8 offer[] = {9, 'm', 'o', 'q', 't', '-', '2', '2', 'q', 'x'};
  static const u8 want[]  = {0,   10,  9,   'm', 'o', 'q',
                             't', '-', '2', '2', 'q', 'x'};
  wired_span      data;
  tlsca_begin(wired_span_of(offer, sizeof(offer)));
  CHECK(
      salpn_find_extension(tlsca_ch(), ALPN_TYPE, &data) &&
      bytes_span_eq(data, wired_span_of(want, sizeof(want))));
}

static void test_tlsc_alpn_reply_must_be_offered(void) {
  /* EncryptedExtensions: one ALPN extension replying "http/1.1", not
   * among the offered "moqt-22qx". */
  static const u8 offer[] = {9, 'm', 'o', 'q', 't', '-', '2', '2', 'q', 'x'};
  static const u8 ee[]    = {8, 0, 0,   17,  0,   15,  0,   16,  0,   11, 0,
                             9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  tlsca_begin(wired_span_of(offer, sizeof(offer)));
  CHECK(!tlsc_on_ee(&tlsca_c, wired_span_of(ee, sizeof(ee)), &(tlsc_io){0, 0}));
  CHECK(
      tlsca_c.state == TLSC_ERR && tlsca_c.alert == TLSC_AL_ILLEGAL_PARAMETER);
}

static void test_tlsc_alpn_reply_accepted(void) {
  /* EncryptedExtensions: one ALPN extension replying "moqt-22qx". */
  static const u8 offer[] = {9, 'm', 'o', 'q', 't', '-', '2', '2', 'q', 'x'};
  static const u8 ee[]   = {8,  0, 0,   18,  0,   16,  0,   16,  0,   12,  0,
                            10, 9, 'm', 'o', 'q', 't', '-', '2', '2', 'q', 'x'};
  static const u8 want[] = {'m', 'o', 'q', 't', '-', '2', '2', 'q', 'x'};
  tlsca_begin(wired_span_of(offer, sizeof(offer)));
  CHECK(tlsc_on_ee(&tlsca_c, wired_span_of(ee, sizeof(ee)), &(tlsc_io){0, 0}));
  CHECK(tlsca_c.state == TLSC_HANDSHAKE && tlsca_c.stage == TLSC_WAIT_CERT);
  CHECK(bytes_span_eq(tlsc_alpn(&tlsca_c), wired_span_of(want, sizeof(want))));
}

/* RFC 7301 3.1: the prefix length(s) must exactly fill cfg.alpn; a
 * declared length overrunning the rest of the body is refused. */
static void test_tlsc_alpn_cfg_prefix_mismatch(void) {
  static const u8 bad[] = {5, 'h', 'i'}; /* declares 5, only 2 bytes follow */
  CHECK(!tlsca_start(wired_span_of(bad, sizeof(bad))));
  CHECK(tlsca_c.state == TLSC_ERR);
}

/* RFC 7301 3.1: ProtocolName<1..2^8-1>, a zero-length name is refused. */
static void test_tlsc_alpn_cfg_zero_len_name(void) {
  static const u8 bad[] = {0, 'x'};
  CHECK(!tlsca_start(wired_span_of(bad, sizeof(bad))));
  CHECK(tlsca_c.state == TLSC_ERR);
}

/* A cfg.alpn body over TLS_ALPN_LIST_MAX is refused outright. */
static void test_tlsc_alpn_cfg_over_long(void) {
  static u8 bad[TLS_ALPN_LIST_MAX + 1];
  CHECK(!tlsca_start(wired_span_of(bad, sizeof(bad))));
  CHECK(tlsca_c.state == TLSC_ERR);
}

void test_tlsc_alpn(void) {
  test_tlsc_alpn_default_on_wire();
  test_tlsc_alpn_custom_on_wire();
  test_tlsc_alpn_reply_must_be_offered();
  test_tlsc_alpn_reply_accepted();
  test_tlsc_alpn_cfg_prefix_mismatch();
  test_tlsc_alpn_cfg_zero_len_name();
  test_tlsc_alpn_cfg_over_long();
}
