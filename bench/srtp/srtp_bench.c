/* Time per packet of SRTP (both profiles) and of the AES-128-GCM under it
 * and under QUIC, at packet sizes. Hosted, outside the unity build, linked
 * against the shipped freestanding objects (build/libwired.a).
 *
 * One sample protects and then opens PKTS packets in order; the table gives
 * the median and the 10th percentile of ROUNDS samples, so a pre-empted
 * sample does not count. Every packet is opened again and compared: a run
 * that computes nothing fails.
 *
 * `srtp_bench` uses the CPU's AES instructions when it has them,
 * `srtp_bench soft` the software path. Pin it (`taskset -c N`) and compare
 * builds only when their runs took turns on the same machine. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "app/webrtc/srtp/srtp.h"
#include "common/bytes/util/be.h"

#define PKTS 32 /* 32 * 1536 octets: about one L1 data cache */
#define ROUNDS 2001
#define ROUNDS_SOFT 21
#define HDR 12 /* RTP fixed header (RFC 3550 5.1) */

static u8  pkt[PKTS][1536];
static u8  plain[1536];
static usz len[PKTS];
static u64 seal_ns[ROUNDS], open_ns[ROUNDS];

static u64 now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (u64)t.tv_sec * 1000000000ull + (u64)t.tv_nsec;
}

static int by_value(const void* a, const void* b) {
  u64 x = *(const u64*)a, y = *(const u64*)b;
  return (x > y) - (x < y);
}

static void check(int ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "srtp_bench: %s failed\n", what);
    exit(1);
  }
}

/* What is measured: seal and open packet i of the batch in place. */
typedef struct {
  const char* name;
  u16         profile; /* 0 = the bare AEAD with a 12-octet header */
} bench;

static srtp    tx, rx;
static gcm_key key;
static u16     seq;
static u64     count; /* of sealed packets: the bare AEAD's nonce */

static void fill(usz n) {
  for (usz i = 0; i < PKTS; i++) {
    memcpy(pkt[i], plain, n);
    be_put_be16(pkt[i] + 2, seq++);
    len[i] = n;
  }
}

static void seal_srtp(usz n) {
  int ok = 1;
  (void)n;
  for (usz i = 0; i < PKTS; i++) {
    ok &= srtp_protect(&tx, pkt[i], &len[i], sizeof pkt[i]);
  }
  check(ok, "srtp_protect");
}

static void open_srtp(usz n) {
  int ok = 1;
  (void)n;
  for (usz i = 0; i < PKTS; i++) {
    ok &= srtp_unprotect(&rx, pkt[i], &len[i]);
  }
  check(ok, "srtp_unprotect");
}

static void nonce_of(u64 i, u8 iv[GCM_NONCE]) {
  be_put_be32(iv, 0);
  be_put_be64(iv + 4, i);
}

static void seal_gcm(usz n) {
  u8 iv[GCM_NONCE];
  for (usz i = 0; i < PKTS; i++) {
    nonce_of(count + i, iv);
    len[i] = HDR + gcm_key_seal(
                       &key, iv, wired_span_of(pkt[i], HDR),
                       wired_span_of(pkt[i] + HDR, n - HDR), pkt[i] + HDR);
  }
}

static void open_gcm(usz n) {
  u8  iv[GCM_NONCE];
  int ok = 1;
  for (usz i = 0; i < PKTS; i++) {
    nonce_of(count + i, iv);
    ok &= gcm_key_open(
        &key, iv, wired_span_of(pkt[i], HDR),
        wired_span_of(pkt[i] + HDR, len[i] - HDR), pkt[i] + HDR);
    len[i] = n;
  }
  count += PKTS;
  check(ok, "gcm_key_open");
}

static void round_of(const bench* b, usz n, usz r) {
  u64 t0, t1, t2;
  fill(n);
  t0 = now_ns();
  (b->profile ? seal_srtp : seal_gcm)(n);
  t1 = now_ns();
  check(memcmp(pkt[PKTS - 1] + HDR, plain + HDR, n - HDR) != 0, "encryption");
  seal_ns[r] = t1 - t0;
  t1         = now_ns();
  (b->profile ? open_srtp : open_gcm)(n);
  t2         = now_ns();
  open_ns[r] = t2 - t1;
  check(memcmp(pkt[PKTS - 1] + HDR, plain + HDR, n - HDR) == 0, "round trip");
}

static void report(const bench* b, const char* op, usz n, u64* ns, usz rounds) {
  qsort(ns, rounds, sizeof *ns, by_value);
  double mid = (double)ns[rounds / 2] / PKTS;
  printf(
      "%-10s %-6s %5zu %9.1f %9.1f %9.0f\n", b->name, op, (size_t)n, mid,
      (double)ns[rounds / 10] / PKTS, (double)n * 8000 / mid);
}

static void run(const bench* b, usz n, usz rounds) {
  static const u8 mk[SRTP_KEY_LEN]    = {1, 2, 3, 4, 5, 6, 7, 8};
  static const u8 salt[SRTP_SALT_LEN] = {9, 8, 7, 6, 5, 4, 3, 2};
  if (b->profile) {
    check(srtp_init(&tx, b->profile, mk, salt), "srtp_init");
    check(srtp_init(&rx, b->profile, mk, salt), "srtp_init");
  }
  gcm_key_init(&key, mk);
  seq = 0;
  for (usz r = 0; r < rounds; r++) {
    round_of(b, n, r);
  }
  report(b, "seal", n, seal_ns, rounds);
  report(b, "open", n, open_ns, rounds);
}

/* What a key costs once: the number a per-packet set-up would add. */
static void run_keys(usz rounds) {
  static const u8 mk[SRTP_KEY_LEN] = {1};
  bench           b                = {"gcm key", 0};
  for (usz r = 0; r < rounds; r++) {
    u64 t0 = now_ns();
    for (usz i = 0; i < PKTS; i++) {
      gcm_key_init(&key, mk);
    }
    seal_ns[r] = now_ns() - t0;
  }
  report(&b, "init", 16, seal_ns, rounds);
}

int main(int argc, char** argv) {
  static const bench benches[] = {
      {"gcm", 0},
      {"srtp gcm", SRTP_PROFILE_GCM128},
      {"srtp cm80", SRTP_PROFILE_CM80}};
  static const usz sizes[] = {100, 160, 576, 1200, 1440};
  int              soft    = argc > 1 && !strcmp(argv[1], "soft");
  usz              rounds  = soft ? ROUNDS_SOFT : ROUNDS;
  gcmx86_cached            = soft;
  plain[0]                 = 0x80; /* version 2 */
  printf("AES instructions: %s\n", gcmx86_supported() ? "yes" : "no");
  printf(
      "%-10s %-6s %5s %9s %9s %9s\n", "what", "op", "size", "ns (p50)",
      "ns (p10)", "Mbit/s");
  run_keys(rounds);
  for (usz b = 0; b < sizeof benches / sizeof *benches; b++) {
    for (usz s = 0; s < sizeof sizes / sizeof *sizes; s++) {
      run(&benches[b], sizes[s], rounds);
    }
  }
  return 0;
}
