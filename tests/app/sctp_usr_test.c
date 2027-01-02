#include "app/sctp_bench.h"
#include "app/sctp_capture_usr.h"

/* A recorded association with usrsctp, played again: its packets in, and
 * what we send must be, byte for byte, what it accepted then. Covers both
 * ends starting, I-DATA (RFC 8260 2.1) in order, unordered and in pieces,
 * I-FORWARD-TSN (2.3.1), and an Incoming SSN Reset Request that we answer
 * with an Outgoing one (RFC 6525 5.2.3). */

static u8  sctpus_out[32][SCTP_MTU];
static usz sctpus_outn[32];
static usz sctpus_n;
static usz sctpus_msgs, sctpus_bytes, sctpus_asks, sctpus_ups;
static u16 sctpus_last;

static void sctpus_send(void* ctx, wired_span p) {
  (void)ctx;
  CHECK(sctpus_n < 32);
  bytes_memcpy(sctpus_out[sctpus_n % 32], p.p, p.n);
  sctpus_outn[sctpus_n++ % 32] = p.n;
}

/* Our half of the script wrote the stream first, then a serial number that
 * the bytes after it follow from. */
static void sctpus_msg(void* ctx, u16 sid, u32 ppid, wired_span m) {
  const u32 ser = be_get_be32(m.p + 4);
  (void)ctx;
  CHECK(ppid == 53 && be_get_be16(m.p) == sid);
  for (usz i = 8; i < m.n; i++) {
    CHECK(m.p[i] == (u8)(ser * 31 + i * 7 + (i >> 8)));
  }
  sctpus_msgs++;
  sctpus_bytes += m.n;
  sctpus_last = sid;
}

static void sctpus_reset(void* ctx, u16 sid) {
  (void)ctx;
  (void)sid;
}

static void sctpus_ask(void* ctx, u16 sid) {
  (void)ctx;
  CHECK(sid == 3);
  sctpus_asks++;
}

static void sctpus_up(void* ctx) {
  (void)ctx;
  sctpus_ups++;
}

static void sctpus_down(void* ctx, int why) {
  (void)ctx;
  (void)why;
  CHECK(0);
}

static void sctpus_part(
    void* ctx, u16 sid, u32 ppid, u32 off, wired_span m, int state) {
  (void)ctx;
  (void)sid;
  (void)ppid;
  (void)off;
  (void)m;
  (void)state;
  CHECK(0);
}

static const sctp_io sctpus_io = {
    0,         sctpus_send, sctpus_msg,  sctpus_reset,
    sctpus_up, sctpus_down, sctpus_part, sctpus_ask};

static usz sctpus_hex(const char* h, u8* out) {
  usz n = 0;
  for (; h[2 * n]; n++) {
    out[n] = (u8)(ascii_hex((u8)h[2 * n]) << 4 | ascii_hex((u8)h[2 * n + 1]));
  }
  return n;
}

/* Our side as it was: its INIT tells the tag and TSN. */
static void sctpus_start(sctp* s, u64 now, const u8* init) {
  const sctp_cfg cfg = {
      .local_port = 5000, .remote_port = 5000, .interleave = 1};
  CHECK(sctp_init(s, &cfg));
  for (u8 i = 0; i < 32; i++) {
    s->key[i] = i;
  }
  sctp_connect(s, now, &sctpus_io);
  sctp_tcb_ours(s, be_get_be32(init + 16), be_get_be32(init + 28));
}

/* The one message of ours, sent when the record has it. */
static void sctpus_say(sctp* s, u64 now, const u8* b, usz n) {
  const sctp_sendopt o = {.sid = 3, .ppid = 51};
  if (b[12] == 64) {
    CHECK(sctp_send(s, now, &o, wired_span_of(b + 32, n - 32), &sctpus_io));
  }
}

static void sctpus_want(sctp* s, usz at, const sctpcap_pkt* k) {
  static u8 b[1500];
  const usz n = sctpus_hex(k->hex, b);
  sctpus_say(s, k->at, b, n);
  sctp_tick(s, k->at, &sctpus_io);
  CHECK(at < sctpus_n);
  CHECK(bytes_span_eq(
      wired_span_of(sctpus_out[at % 32], sctpus_outn[at % 32]),
      wired_span_of(b, n)));
}

static void test_sctpus_play(void) {
  static sctp s;
  static u8   b[1500];
  usz         at = 1;
  sctpus_hex(sctpcap_usr[0].hex, b);
  sctpus_start(&s, sctpcap_usr[0].at, b);
  for (usz i = 1; i < sizeof sctpcap_usr / sizeof sctpcap_usr[0]; i++) {
    const sctpcap_pkt* k = &sctpcap_usr[i];
    if (k->dir == 'O') {
      sctpus_want(&s, at++, k);
    } else {
      usz n = sctpus_hex(k->hex, b);
      sctp_on_packet(&s, k->at, wired_span_of(b, n), &sctpus_io);
    }
  }
  CHECK(at == sctpus_n && s.idata && sctpus_ups == 1 && sctpus_asks == 1);
  CHECK(sctpus_msgs == 4 && sctpus_bytes == 962 && sctpus_last == 6);
  CHECK(sctp_state(&s) == SCTP_ESTABLISHED && s.rx_n == 0 && s.tx_held == 0);
  CHECK(sctp_stream_find(&s, 3)->out == 0);
}

void test_sctp_usr(void) { test_sctpus_play(); }
