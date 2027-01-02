/* libFuzzer harness for SCTP over DTLS and the data channels on it
 * (RFC 9260, 8832, 3758, 6525, 8260, 8899). The input is a script of packets
 * and calls. Byte 0 picks the mode: bit 0 feeds raw packets to a fresh
 * association, otherwise an established one gets chunks in well-formed
 * packets (tag and TSN filled in), so that the fuzzer reaches the state
 * behind them. Bit 1 adds I-DATA and path MTU discovery. Each step is a
 * length byte pair and that many bytes. Checked: every packet out is 16 ..
 * SCTP_MTU bytes (FZ_MAX_PKT with bit 1) with chunk lengths that walk to its
 * end, messages are at most SCTP_MSG_MAX, and after each step both stores
 * account for every block and the flight size for every chunk; else abort.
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
#include "app/webrtc/dcep/rtcdc_part.c"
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
#include "app/webrtc/sctp/sctp_fwdin.c"
#include "app/webrtc/sctp/sctp_hb.c"
#include "app/webrtc/sctp/sctp_in.c"
#include "app/webrtc/sctp/sctp_initack.c"
#include "app/webrtc/sctp/sctp_lost.c"
#include "app/webrtc/sctp/sctp_param.c"
#include "app/webrtc/sctp/sctp_pkt.c"
#include "app/webrtc/sctp/sctp_pmtu.c"
#include "app/webrtc/sctp/sctp_relieve.c"
#include "app/webrtc/sctp/sctp_rst.c"
#include "app/webrtc/sctp/sctp_rstask.c"
#include "app/webrtc/sctp/sctp_rstout.c"
#include "app/webrtc/sctp/sctp_rstreq.c"
#include "app/webrtc/sctp/sctp_rtt.c"
#include "app/webrtc/sctp/sctp_rx.c"
#include "app/webrtc/sctp/sctp_rxblk.c"
#include "app/webrtc/sctp/sctp_rxmap.c"
#include "app/webrtc/sctp/sctp_rxmsg.c"
#include "app/webrtc/sctp/sctp_rxorder.c"
#include "app/webrtc/sctp/sctp_rxpart.c"
#include "app/webrtc/sctp/sctp_rxpurge.c"
#include "app/webrtc/sctp/sctp_rxq.c"
#include "app/webrtc/sctp/sctp_sackout.c"
#include "app/webrtc/sctp/sctp_sched.c"
#include "app/webrtc/sctp/sctp_setup.c"
#include "app/webrtc/sctp/sctp_stream.c"
#include "app/webrtc/sctp/sctp_t3.c"
#include "app/webrtc/sctp/sctp_tcb.c"
#include "app/webrtc/sctp/sctp_tx.c"
#include "app/webrtc/sctp/sctp_txadd.c"
#include "app/webrtc/sctp/sctp_txq.c"
#include "app/webrtc/sctp/sctp_txsent.c"
#include "common/bytes/crc/crc32.c"
#include "common/platform/rng/rng.c"
#include "crypto/symmetric/hash/hash/hmac.c"
#include "crypto/symmetric/hash/hash/sha256.c"
#include "crypto/symmetric/hash/hash/sha384.c"
#include "crypto/symmetric/hash/hash/sha512.c"
#include "crypto/symmetric/hash/hash/sha512_put.c"

static rtcdc fz_d;
static u64   fz_now;
static int   fz_ext;    /* bit 1 of the mode */
static u8    fz_hb[12]; /* info of the last path MTU probe */

#define FZ_MAX_PKT 1412

/* 12 bytes of header, then chunks up to the end. */
static void fz_walk(wired_span p) {
  usz at = 12;
  if (p.n < 16 || p.n > (fz_ext ? FZ_MAX_PKT : SCTP_MTU)) {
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
  if (p.n >= SCTP_MTU && p.p[12] == 4) {
    memcpy(fz_hb, p.p + 16, sizeof fz_hb);
  }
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
  if (m.n > SCTP_MSG_MAX || sctp_state(&fz_d.s) == SCTP_CLOSED) {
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
  static const u8 il[]   = {0xc0, 0,   0, 4, 0x80, 8, 0, 8, 130, 192,
                            64,   194, 0, 7, 0,    8, 1, 2, 3,   4};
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
  memcpy(b + 20, fz_ext ? il : exts, sizeof exts);
  fz_packet(fz_d.s.my_tag, b, sizeof b);
  fz_packet(fz_d.s.my_tag, ack, 4);
}

static void fz_first(int raw) {
  const sctp_cfg cfg = {
      .local_port  = 5000,
      .remote_port = 5000,
      .zero_csum   = 1,
      .max_pkt     = fz_ext ? FZ_MAX_PKT : 0,
      .interleave  = fz_ext};
  if (!rtcdc_init(&fz_d, &cfg, 0)) {
    abort();
  }
  memset(fz_d.s.key, 1, sizeof fz_d.s.key);
  if (!raw) {
    rtcdc_connect(&fz_d, fz_now, &fz_io);
    fz_establish();
  }
}

static void fz_setup(u8 mode) {
  static int   done[4];
  static rtcdc keep[4];
  fz_now = 1000000;
  fz_ext = mode >> 1;
  if (!done[mode]) {
    done[mode] = 1;
    fz_first(mode & 1);
    memcpy(&keep[mode], &fz_d, sizeof fz_d);
  }
  memcpy(&fz_d, &keep[mode], sizeof fz_d);
  memset(fz_hb, 0, sizeof fz_hb);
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

/* The peer's answer to the last probe. */
static void fz_probed(void) {
  u8 b[4 + sizeof fz_hb] = {5, 0, 0, sizeof b};
  memcpy(b + 4, fz_hb, sizeof fz_hb);
  fz_packet(fz_d.s.my_tag, b, sizeof b);
}

/* Thirty pieces of a large message on a stream, to fill the store with few
 * input bytes; the first has the B bit, none the E bit. */
static void fz_burst(u8 arg) {
  static u8 b[1020] = {64, 0, 1020 >> 8, 1020 & 0xff};
  for (u32 i = 0; i < 30; i++) {
    b[1] = (u8)((i + (arg >> 5) == 0) << 1);
    be_put_be32(b + 4, fz_d.s.rx_cum + 1);
    be_put_be16(b + 8, arg & 31);
    be_put_be32(b + 12, 1);
    be_put_be32(b + 16, b[1] ? 53 : (arg >> 5) * 30 + i);
    fz_packet(fz_d.s.my_tag, b, sizeof b);
  }
}

static void fz_call(u8 op, u8 arg) {
  const rtcdc_opt o = {arg & 1, (u16)(arg >> 1) % 3, arg, arg};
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
  } else if (op == 5) {
    fz_probed();
  } else if (op == 6) {
    sctp_path_changed(&fz_d.s);
  } else if (op == 7) {
    fz_burst(arg);
  } else {
    rtcdc_close(&fz_d, fz_now, arg & 7, &fz_io);
  }
}

/* What is held is sorted, entry by entry, and no run is too long. */
static void fz_order(void) {
  const sctp* s = &fz_d.s;
  usz         a, b;
  for (usz i = 1; i < s->rx_n; i++) {
    for (usz k = 0; k < i; k++) {
      if (!sctp_rx_before(s, &s->rxq[k], &s->rxq[i])) {
        abort();
      }
    }
  }
  for (usz i = 0; i < s->rx_n; i = b) {
    (void)sctp_rxq_run(s, i, &a, &b);
    if (a != i || sctp_rxq_size(s, a, b) > SCTP_MSG_MAX) {
      abort();
    }
  }
}

typedef struct {
  usz n; /* chunks seen: a list that loops ends the run */
  usz blocks, bytes, flight, nrtx;
} fz_held;

static void fz_hold(fz_held* h, const sctp_txent* e) {
  const sctp*      s = &fz_d.s;
  const sctp_chain k = sctp_tx_chain(&fz_d.s);
  if (++h->n > SCTP_TX_CHUNKS) {
    abort();
  }
  h->blocks += sctp_chain_blocks(&k, e->len);
  h->bytes += e->len;
  h->flight += e->st == SCTP_TX_FLIGHT ? sctp_wire(s, e) : 0;
  h->nrtx += e->st == SCTP_TX_RTX;
}

/* What is not free is held by a chunk, and the counters say what the chunks
 * are. */
static void fz_account_tx(void) {
  const sctp* s = &fz_d.s;
  fz_held     h = {0};
  for (u32 i = s->tx_una; i != s->tx_nxt; i++) {
    fz_hold(&h, sctp_tx_at(&fz_d.s, i));
  }
  for (usz i = 0; i < s->nstrm; i++) {
    u16 at = s->strm[i].head;
    for (u16 k = 0; k < s->strm[i].pend; k++) {
      fz_hold(&h, &s->txq[at]);
      at = s->txq[at].next;
    }
  }
  if (h.bytes != s->tx_held || h.blocks + s->tx_nfree != SCTP_TX_BLOCKS ||
      h.flight != s->flight || h.nrtx != s->nrtx ||
      h.n != s->tx_end - s->tx_una) {
    abort();
  }
}

static void fz_account(void) {
  const sctp* s = &fz_d.s;
  usz         n = s->rx_nfree;
  for (usz i = 0; i < s->rx_n; i++) {
    n += sctp_blocks(s->rxq[i].len);
  }
  if (sctp_state(s) != SCTP_CLOSED) {
    fz_account_tx();
    if (n != SCTP_RX_BLOCKS) {
      abort();
    }
  }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  size_t at = 1;
  int    raw;
  if (!size) {
    return 0;
  }
  raw = data[0] & 1;
  fz_setup(data[0] & 3);
  while (at + 2 <= size) {
    size_t n  = (size_t)(data[at] & 7) << 8 | data[at + 1];
    u8     op = data[at] >> 5;
    at += 2;
    if (op) {
      fz_call(op, data[at - 1]);
      fz_account();
      continue;
    }
    n = n < size - at ? n : size - at;
    fz_step(raw, data + at, n < 1400 ? n : 1400);
    at += n;
    fz_order();
    fz_account();
  }
  rtcdc_tick(&fz_d, fz_now + 100000, &fz_io);
  fz_account();
  return 0;
}
