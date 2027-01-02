/* libFuzzer harness for SCTP over DTLS and the data channels on it
 * (RFC 9260, 8832, 3758, 6525). The input is a script of packets and calls.
 * Byte 0 picks the mode: bit 0 feeds raw packets to a fresh association,
 * otherwise an established one gets chunks in well-formed packets (tag and
 * TSN filled in), so that the fuzzer reaches the state behind them. Each
 * step is a length byte pair and that many bytes. Checked: every packet out
 * is 16 .. SCTP_MTU bytes with chunk lengths that walk to its end and
 * messages are at most SCTP_MSG_MAX; else abort.
 * Hosted build only -- mirrors tests/run.c's unity-include style, but this
 * file itself may use the standard library since it lives outside src/.
 * Seeds: fuzz/corpus/fuzz_sctp/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/webrtc/dcep/rtcdc.c"
#include "app/webrtc/dcep/rtcdc_chan.c"
#include "app/webrtc/dcep/rtcdc_dcep.c"
#include "app/webrtc/dcep/rtcdc_ev.c"
#include "app/webrtc/sctp/sctp.c"
#include "app/webrtc/sctp/sctp_ack.c"
#include "app/webrtc/sctp/sctp_acked.c"
#include "app/webrtc/sctp/sctp_api.c"
#include "app/webrtc/sctp/sctp_cc.c"
#include "app/webrtc/sctp/sctp_collide.c"
#include "app/webrtc/sctp/sctp_cookie.c"
#include "app/webrtc/sctp/sctp_down.c"
#include "app/webrtc/sctp/sctp_drop.c"
#include "app/webrtc/sctp/sctp_fwd.c"
#include "app/webrtc/sctp/sctp_hb.c"
#include "app/webrtc/sctp/sctp_in.c"
#include "app/webrtc/sctp/sctp_initack.c"
#include "app/webrtc/sctp/sctp_lost.c"
#include "app/webrtc/sctp/sctp_param.c"
#include "app/webrtc/sctp/sctp_pkt.c"
#include "app/webrtc/sctp/sctp_rst.c"
#include "app/webrtc/sctp/sctp_rstout.c"
#include "app/webrtc/sctp/sctp_rstreq.c"
#include "app/webrtc/sctp/sctp_rtt.c"
#include "app/webrtc/sctp/sctp_rx.c"
#include "app/webrtc/sctp/sctp_rxblk.c"
#include "app/webrtc/sctp/sctp_rxmap.c"
#include "app/webrtc/sctp/sctp_rxmsg.c"
#include "app/webrtc/sctp/sctp_rxpurge.c"
#include "app/webrtc/sctp/sctp_rxq.c"
#include "app/webrtc/sctp/sctp_sackout.c"
#include "app/webrtc/sctp/sctp_setup.c"
#include "app/webrtc/sctp/sctp_stream.c"
#include "app/webrtc/sctp/sctp_t3.c"
#include "app/webrtc/sctp/sctp_tcb.c"
#include "app/webrtc/sctp/sctp_tx.c"
#include "app/webrtc/sctp/sctp_txq.c"
#include "common/bytes/crc/crc32.c"
#include "common/platform/rng/rng.c"
#include "crypto/symmetric/hash/hash/hmac.c"
#include "crypto/symmetric/hash/hash/sha256.c"
#include "crypto/symmetric/hash/hash/sha384.c"
#include "crypto/symmetric/hash/hash/sha512.c"
#include "crypto/symmetric/hash/hash/sha512_put.c"

static rtcdc fz_d;
static u64   fz_now;

/* 12 bytes of header, then chunks up to the end. */
static void fz_walk(wired_span p) {
  usz at = 12;
  if (p.n < 16 || p.n > SCTP_MTU) {
    abort();
  }
  while (at < p.n) {
    usz n = be_get_be16(p.p + at + 2);
    if (n < 4 || at + n > p.n) {
      abort();
    }
    at += (n + 3) & ~(usz)3;
  }
}

static void fz_send(void* ctx, wired_span p) {
  (void)ctx;
  fz_walk(p);
}

static void fz_none(void* ctx) { (void)ctx; }

static void fz_down(void* ctx, int why) {
  (void)ctx;
  (void)why;
}

static const rtcdc_io fz_io;

static void fz_open(void* ctx, u16 sid, wired_span l, wired_span p) {
  (void)ctx;
  if (l.n > RTCDC_NAME_MAX || p.n > RTCDC_NAME_MAX) {
    abort();
  }
  (void)rtcdc_send(&fz_d, fz_now, sid, 1, l, &fz_io);
}

/* Echo; the first byte may ask for more. */
static void fz_msg(void* ctx, u16 sid, int text, wired_span m) {
  (void)ctx;
  if (m.n > SCTP_MSG_MAX) {
    abort();
  }
  (void)rtcdc_send(&fz_d, fz_now, sid, text, m, &fz_io);
  if (m.n && m.p[0] == 'c') {
    rtcdc_close(&fz_d, fz_now, sid, &fz_io);
  }
  if (m.n && m.p[0] == 'a') {
    sctp_abort(&fz_d.s, fz_now, 0);
  }
}

static void fz_close(void* ctx, u16 sid) {
  (void)ctx;
  (void)sid;
}

static const rtcdc_io fz_io = {0,       fz_send, fz_none, fz_down,
                               fz_open, fz_msg,  fz_close};

static void fz_sum(u8* b, usz n) {
  u32 c;
  memset(b + 8, 0, 4);
  c = crc32c_sum(0, wired_span_of(b, n));
  for (int i = 0; i < 4; i++) {
    b[8 + i] = (u8)(c >> (8 * i));
  }
}

static void fz_packet(u32 tag, const u8* p, usz n) {
  static u8 b[2048];
  be_put_be16(b, 5000);
  be_put_be16(b + 2, 5000);
  be_put_be32(b + 4, tag);
  memcpy(b + 12, p, n);
  fz_sum(b, 12 + n);
  rtcdc_on_packet(&fz_d, fz_now, wired_span_of(b, 12 + n), &fz_io);
}

/* Established against a peer with TSN 1000, tag 7. */
static void fz_establish(void) {
  static const u8 exts[] = {0xc0, 0, 0, 4, 0x80, 8, 0, 6, 130, 192,
                            0,    0, 0, 7, 0,    8, 1, 2, 3,   4};
  static const u8 ack[4] = {11, 0, 0, 4};
  u8              b[20 + sizeof exts];
  memset(b, 0, sizeof b);
  b[0] = 2;
  be_put_be16(b + 2, sizeof b);
  be_put_be32(b + 4, 7);
  be_put_be32(b + 8, 100000);
  be_put_be16(b + 12, 65535);
  be_put_be16(b + 14, 65535);
  be_put_be32(b + 16, 1000);
  memcpy(b + 20, exts, sizeof exts);
  fz_packet(fz_d.s.my_tag, b, sizeof b);
  fz_packet(fz_d.s.my_tag, ack, 4);
}

static void fz_setup(int raw) {
  static int     done[2];
  static rtcdc   keep[2];
  const sctp_cfg cfg = {
      .local_port = 5000, .remote_port = 5000, .zero_csum = 1};
  fz_now = 1000000;
  if (!done[raw]) {
    done[raw] = 1;
    if (!rtcdc_init(&fz_d, &cfg, 0)) {
      abort();
    }
    memset(fz_d.s.key, 1, sizeof fz_d.s.key);
    if (!raw) {
      rtcdc_connect(&fz_d, fz_now, &fz_io);
      fz_establish();
    }
    memcpy(&keep[raw], &fz_d, sizeof fz_d);
  }
  memcpy(&fz_d, &keep[raw], sizeof fz_d);
}

/* TSNs near the edge: a DATA chunk's first TSN byte pair 0xffff becomes
 * the next one expected, and a SACK's the last one sent. */
static void fz_fix(u8* p, usz n) {
  for (usz at = 0; at + 8 <= n;) {
    usz len = be_get_be16(p + at + 2);
    if (be_get_be16(p + at + 4) == 0xffff) {
      u32 base = p[at] == 3 ? fz_d.s.tx_tsn - 1 : fz_d.s.rx_cum + 1;
      be_put_be32(p + at + 4, base + be_get_be16(p + at + 6));
    }
    if (len < 4) {
      return;
    }
    at += (len + 3) & ~(usz)3;
  }
}

static void fz_step(int raw, const u8* p, usz n) {
  static u8 b[1500];
  fz_now += n & 0xff;
  memcpy(b, p, n);
  if (raw) {
    fz_packet(n & 1 ? fz_d.s.my_tag : 0, b, n);
  } else {
    fz_fix(b, n);
    fz_packet(fz_d.s.my_tag, b, n);
  }
}

static void fz_call(u8 op, u8 arg) {
  const rtcdc_opt o = {arg & 1, (u16)(arg >> 1) % 3, arg};
  static u8       big[SCTP_MSG_MAX];
  fz_now += 8u * arg;
  if (op == 1) {
    rtcdc_tick(&fz_d, fz_now, &fz_io);
  } else if (op == 2) {
    (void)rtcdc_open(
        &fz_d, fz_now, &o, wired_span_of(big, arg), wired_span_of(big, arg),
        &fz_io);
  } else if (op == 3) {
    (void)rtcdc_send(
        &fz_d, fz_now, arg & 7, 0, wired_span_of(big, 255u * arg), &fz_io);
  } else {
    rtcdc_close(&fz_d, fz_now, arg & 7, &fz_io);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  size_t at = 1;
  int    raw;
  if (!size) {
    return 0;
  }
  raw = data[0] & 1;
  fz_setup(raw);
  while (at + 2 <= size) {
    size_t n  = (size_t)(data[at] & 7) << 8 | data[at + 1];
    u8     op = data[at] >> 5;
    at += 2;
    if (op) {
      fz_call(op, data[at - 1]);
      continue;
    }
    n = n < size - at ? n : size - at;
    fz_step(raw, data + at, n < 1400 ? n : 1400);
    at += n;
  }
  rtcdc_tick(&fz_d, fz_now + 100000, &fz_io);
  return 0;
}
