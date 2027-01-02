#include "app/sctp_capture.h"

#include "app/webrtc/dcep/rtcdc.h"
#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Recorded connections with Chrome, Firefox and pion, played again: their
 * packets in, and what we send must be, byte for byte, what they accepted
 * then. Covers setup from both sides (RFC 8841 9.3), DCEP both ways,
 * messages, empty messages, closing a channel, and the end. */

static rtcdc sctpcp_d;
static u64   sctpcp_now;
static u8    sctpcp_out[64][SCTP_MTU];
static usz   sctpcp_outn[64];
static usz   sctpcp_n;
static usz   sctpcp_opens, sctpcp_closes, sctpcp_msgs, sctpcp_ups, sctpcp_downs;
static int   sctpcp_end;
static u8    sctpcp_label[16];
static const rtcdc_io sctpcp_io;

static wired_span sctpcp_str(const char* s, usz n) {
  return wired_span_of((const u8*)s, n);
}

static void sctpcp_send(void* ctx, wired_span p) {
  (void)ctx;
  CHECK(sctpcp_n < 64);
  bytes_memcpy(sctpcp_out[sctpcp_n % 64], p.p, p.n);
  sctpcp_outn[sctpcp_n++ % 64] = p.n;
}

static void sctpcp_up(void* ctx) {
  const rtcdc_opt o = {0};
  int             sid;
  (void)ctx;
  sctpcp_ups++;
  sid = rtcdc_open(
      &sctpcp_d, sctpcp_now, &o, sctpcp_str("srv", 3), sctpcp_str("", 0),
      &sctpcp_io);
  CHECK(sid == 1);
  CHECK(rtcdc_send(
      &sctpcp_d, sctpcp_now, 1, 1, sctpcp_str("hello", 5), &sctpcp_io));
}

static void sctpcp_down(void* ctx, int why) {
  (void)ctx;
  sctpcp_downs++;
  sctpcp_end = why;
}

static void sctpcp_open(void* ctx, u16 sid, wired_span label, wired_span p) {
  (void)ctx;
  (void)p;
  sctpcp_opens++;
  if (sid != 1) {
    bytes_memcpy(sctpcp_label, label.p, label.n);
  }
}

/* Echo, as the recorded peer did; "quit" ends the association. */
static void sctpcp_msg(void* ctx, u16 sid, int text, wired_span m) {
  (void)ctx;
  sctpcp_msgs++;
  if (bytes_span_eq(m, sctpcp_str("quit", 4))) {
    sctpcp_end = 1;
    return;
  }
  CHECK(rtcdc_send(&sctpcp_d, sctpcp_now, sid, text, m, &sctpcp_io));
}

static void sctpcp_close(void* ctx, u16 sid) {
  (void)ctx;
  (void)sid;
  sctpcp_closes++;
}

static const rtcdc_io sctpcp_io = {0,           sctpcp_send, sctpcp_up,
                                   sctpcp_down, sctpcp_open, sctpcp_msg,
                                   sctpcp_close};

static usz sctpcp_hex(const char* h, u8* out) {
  usz n = 0;
  for (; h[2 * n]; n++) {
    out[n] = (u8)(ascii_hex((u8)h[2 * n]) << 4 | ascii_hex((u8)h[2 * n + 1]));
  }
  return n;
}

static void sctpcp_in(const u8* p, usz n) {
  rtcdc_call c;
  sctpcp_end = 0;
  rtcdc_on_packet(&sctpcp_d, sctpcp_now, wired_span_of(p, n), &sctpcp_io);
  if (sctpcp_end == 1 && !sctpcp_downs) {
    rtcdc_begin(&c, &sctpcp_d, sctpcp_now, &sctpcp_io);
    sctp_shutdown(&sctpcp_d.s, sctpcp_now, &c.sio);
  }
}

/* Our next packet is this one. */
static void sctpcp_want(usz* at, const u8* p, usz n) {
  CHECK(*at < sctpcp_n);
  if (*at < sctpcp_n) {
    CHECK(bytes_span_eq(
        wired_span_of(sctpcp_out[*at], sctpcp_outn[*at]), wired_span_of(p, n)));
  }
  (*at)++;
}

/* Our side as it was: its INIT tells the tag and TSN. */
static void sctpcp_start(const u8* init, int zero) {
  const sctp_cfg cfg = {
      .local_port = 5000, .remote_port = 5000, .zero_csum = zero};
  CHECK(rtcdc_init(&sctpcp_d, &cfg, 0));
  for (u8 i = 0; i < 32; i++) {
    sctpcp_d.s.key[i] = i;
  }
  sctpcp_n     = 0;
  sctpcp_opens = sctpcp_closes = sctpcp_msgs = 0;
  sctpcp_ups = sctpcp_downs = 0;
  rtcdc_connect(&sctpcp_d, sctpcp_now, &sctpcp_io);
  sctp_tcb_ours(&sctpcp_d.s, be_get_be32(init + 16), be_get_be32(init + 28));
  sctpcp_d.s.tm[SCTP_T1] = sctpcp_now + 1000;
}

static void sctpcp_play(const sctpcap_pkt* k, usz n) {
  static u8 b[1500];
  usz       at = 1, len;
  for (usz i = 0; i < n; i++) {
    len        = sctpcp_hex(k[i].hex, b);
    sctpcp_now = k[i].at;
    if (!i) {
      sctpcp_start(b, 1);
    } else if (k[i].dir == 'I') {
      sctpcp_in(b, len);
    } else {
      rtcdc_tick(&sctpcp_d, sctpcp_now, &sctpcp_io);
      sctpcp_want(&at, b, len);
    }
  }
  CHECK(at == sctpcp_n);
  CHECK(sctpcp_ups == 1 && sctpcp_downs == 1);
}

static void test_sctpcp_chrome(void) {
  sctpcp_play(sctpcap_chrome, sizeof sctpcap_chrome / sizeof sctpcap_chrome[0]);
  CHECK(sctpcp_opens == 3 && sctpcp_msgs == 3 && sctpcp_closes == 3);
  CHECK(sctpcp_end == SCTP_DOWN_SHUTDOWN && !sctpcp_d.s.peer0);
}

static void test_sctpcp_firefox(void) {
  sctpcp_play(
      sctpcap_firefox, sizeof sctpcap_firefox / sizeof sctpcap_firefox[0]);
  CHECK(sctpcp_opens == 3 && sctpcp_msgs == 3 && sctpcp_closes == 3);
  CHECK(sctpcp_end == SCTP_DOWN_SHUTDOWN && !sctpcp_d.s.peer0);
}

/* pion declares zero checksums and sends them, and FORWARD TSN only in
 * Supported Extensions. */
static void test_sctpcp_pion(void) {
  sctpcp_play(sctpcap_pion, sizeof sctpcap_pion / sizeof sctpcap_pion[0]);
  CHECK(sctpcp_opens == 2 && sctpcp_msgs == 1 && sctpcp_closes == 2);
  CHECK(sctpcp_downs == 1 && sctpcp_end == SCTP_DOWN_ABORT);
  CHECK(bytes_span_eq(wired_span_of(sctpcp_label, 4), sctpcp_str("pion", 4)));
}

void test_sctp_capture(void) {
  test_sctpcp_chrome();
  test_sctpcp_firefox();
  test_sctpcp_pion();
}
