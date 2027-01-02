#include "dtls_client.h"

/* What the path asks for: the retransmission timer (RFC 9147 5.8.2, RFC 6347
 * 4.2.4.1) and the record size (RFC 9147 4.4, RFC 6347 4.1.1.1). */

#define DTLSPH_BOTH(v13) for (int v13 = 0; v13 < 2; v13++)

/* A server that may send without limit, and has sent its first flight. */
static void dtlsph_flight(int v13) {
  dtlst_start(v13);
  dtls_set_path(&dtlst_s, 0, 1);
  dtlst_hello();
}

/* The client's whole answer. */
static void dtlsph_answer(void) {
  dtlst_cert_cli();
  if (!dtlst_c.v13) {
    dtlst_kex();
  }
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  dtlst_ccs();
  dtlst_fin(0);
}

static void dtlsph_update(void) {
  dtls_run r = {&dtlst_s, dtlst_now, &dtlst_io, 0};
  dtls_start_update(&r);
}

/* 1 when the timer fires after exactly ms. */
static int dtlsph_fires_after(u64 ms) {
  u64 had = dtlst_w.bytes;
  dtls_tick(&dtlst_s, dtlst_now + ms - 1, &dtlst_io);
  if (dtlst_w.bytes != had) {
    return 0;
  }
  dtlst_now += ms;
  dtls_tick(&dtlst_s, dtlst_now, &dtlst_io);
  return dtlst_w.bytes > had;
}

/* 9147-088: 1.5 times the round trip that ICE measured, then doubled; no
 * less than 100 ms, no more than 60 s */
static void test_dtls_path_rtt_given(void) {
  static const u32 want[5][2] = {
      {300, 450}, {66, 100}, {1, 100}, {2000, 3000}, {0, 400}};
  DTLSPH_BOTH(v13) {
    for (usz i = 0; i < 5; i++) {
      dtlst_start(v13);
      dtls_set_path(&dtlst_s, want[i][0], 1);
      dtlst_hello();
      CHECK(dtlsph_fires_after(want[i][1]));
      CHECK(dtlsph_fires_after(2 * (u64)want[i][1]));
    }
  }
  CHECK(dtlsfl_timer(0xffffffff) == DTLSFL_RTO_MAX);
}

/* Known only when the flight is out: the next timer to be armed has it. Once
 * the flight was sent again, the longer timer stays. */
static void test_dtls_path_rtt_late(void) {
  dtlsph_flight(1);
  dtls_set_path(&dtlst_s, 100, 1);
  CHECK(dtlsph_fires_after(400));
  CHECK(dtlst_s.out.rto == 300);
  dtls_set_path(&dtlst_s, 100, 1);
  CHECK(dtlst_s.out.rto == 300);
}

/* valid ends the limit of RFC 9147 5.1; the round trip time does not */
static void test_dtls_path_valid(void) {
  DTLSPH_BOTH(v13) {
    for (int valid = 0; valid < 2; valid++) {
      u64 in;
      dtlst_start(v13);
      dtlst_hello();
      in = dtlst_s.credit + dtlst_w.bytes;
      dtls_set_path(&dtlst_s, 50, valid);
      for (int i = 0; i < 8; i++) {
        dtls_tick(&dtlst_s, dtlst_now += 20000, &dtlst_io);
      }
      CHECK((dtlst_w.bytes > in) == valid);
      CHECK(!dtlst_s.validated);
    }
  }
}

/* 9147-089: an exchange without a repetition sets the timer to 1.5 times its
 * round trip */
static void test_dtls_path_rtt_measured(void) {
  dtlst_to_flight(1);
  dtlst_now += 200;
  dtlst_cert_cli();
  CHECK(dtlst_s.out.rto == 300 && dtlst_s.out.at == 0);
  dtlst_now += 5000; /* only the first answer measures */
  dtlst_verify(dtlsfx_cli_priv, 0x0403);
  dtlst_fin(0);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP && dtlst_s.out.rto == 300);
  dtlsph_update();
  CHECK(dtlsph_fires_after(300));
}

/* 6347-052: 1.2 measures with the client's whole flight */
static void test_dtls_path_rtt_measured12(void) {
  dtlst_to_finished(0);
  CHECK(dtlst_s.out.rto == 400);
  dtlst_now += 200;
  dtlst_fin(0);
  CHECK(dtls_state(&dtlst_s) == DTLS_UP && dtlst_s.out.rto == 300);
}

/* 9147-089, 6347-052: after a loss the value reached stays, for the next
 * flight too, since the answer may be to either transmission (Karn) */
static void test_dtls_path_rtt_kept_after_loss(void) {
  DTLSPH_BOTH(v13) {
    dtlsph_flight(v13);
    CHECK(dtlsph_fires_after(400) && dtlsph_fires_after(800));
    dtlst_read();
    dtlsph_answer();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP && dtlst_s.out.rto == 1600);
  }
}

/* ... and the next exchange without one measures again. An ACK does as an
 * answer does (RFC 9147 5.8.2: "transmitted and acknowledged"). */
static void test_dtls_path_rtt_after_recovery(void) {
  dtlsack a = {0};
  u8      b[DTLSACK_LEN];
  dtlst_connect(1);
  dtlst_s.out.rto = 1600;
  dtlsph_update();
  CHECK(dtlst_s.out.at == dtlst_now + 1600);
  dtlsack_add(&a, (dtlsack_rn){3, dtlst_s.rec.tx[1].seq - 1});
  dtlst_now += 400;
  dtlst_put_rec(26, 3, wired_span_of(b, dtlsack_write(&a, b)));
  CHECK(!dtlst_s.update && dtlst_s.out.rto == 600);
}

/* A timer that stayed at its longest still sends the next flight twice. */
static void test_dtls_path_longest_timer(void) {
  dtlst_connect(1);
  dtlst_s.out.rto = DTLSFL_RTO_MAX;
  dtlsph_update();
  CHECK(dtlsph_fires_after(DTLSFL_RTO_MAX));
  dtls_tick(&dtlst_s, dtlst_now + DTLSFL_RTO_MAX, &dtlst_io);
  CHECK(dtls_state(&dtlst_s) == DTLS_FAILED);
}

/* n timeouts on a path that is dead; 1 when each sent the flight. */
static int dtlsph_dead_for(int n) {
  int ok = 1;
  for (int i = 0; i < n; i++) {
    u64 had = dtlst_w.bytes;
    dtls_tick(&dtlst_s, dtlst_now = dtlst_s.out.at, &dtlst_io);
    ok &= dtlst_w.bytes > had;
    dtlst_w.n = 0;
  }
  return ok;
}

/* RFC 9147 5.8.2, on a path about which the old one's losses say nothing:
 * the flight leaves at once, and the first wait is the initial one, also
 * after seven transmissions */
static void test_dtls_path_new(void) {
  static const u32 want[3][2] = {{0, 400}, {300, 450}, {40000, 60000}};
  DTLSPH_BOTH(v13) {
    for (int i = 0; i < 6; i++) {
      u64 had;
      dtlsph_flight(v13);
      dtlst_w.n = 0;
      CHECK(dtlsph_dead_for(i < 3 ? 2 : 6));
      dtls_set_path(&dtlst_s, want[i % 3][0], 1);
      dtls_new_path(&dtlst_s, want[i % 3][0]);
      had = dtlst_w.bytes;
      dtls_tick(&dtlst_s, ++dtlst_now, &dtlst_io);
      CHECK(dtlst_w.bytes > had);
      CHECK(dtlst_s.out.at == dtlst_now + want[i % 3][1]);
      dtlst_read();
      CHECK(dtlst_c.cv_ok);
      dtlsph_answer();
      CHECK(dtls_state(&dtlst_s) == DTLS_UP);
    }
  }
}

/* ... and then doubles as ever */
static void test_dtls_path_new_backs_off(void) {
  dtlsph_flight(1);
  CHECK(dtlsph_dead_for(3));
  dtls_new_path(&dtlst_s, 0);
  CHECK(dtlsph_dead_for(1));
  CHECK(dtlsph_fires_after(400) && dtlsph_fires_after(800));
}

/* However often the address changes, a flight leaves DTLSFL_ROUNDS times,
 * and its timer still comes to an end. */
static void test_dtls_path_new_is_bounded(void) {
  DTLSPH_BOTH(v13) {
    u64 had;
    dtlsph_flight(v13);
    for (int i = 0; i < 40; i++) {
      dtls_new_path(&dtlst_s, 0);
      dtls_tick(&dtlst_s, ++dtlst_now, &dtlst_io);
      dtlst_w.n = 0;
      CHECK(dtlst_s.out.rounds == (i < 8 ? i + 2 : DTLSFL_ROUNDS));
    }
    had = dtlst_w.bytes;
    for (int i = 0; i < 9; i++) {
      dtls_tick(&dtlst_s, dtlst_now += 60000, &dtlst_io);
    }
    CHECK(dtlst_w.bytes == had && dtls_state(&dtlst_s) == DTLS_FAILED);
  }
}

/* No flight waits: before the ClientHello, and when up. */
static void test_dtls_path_new_without_flight(void) {
  DTLSPH_BOTH(v13) {
    u64 had;
    dtlst_start(v13);
    dtls_new_path(&dtlst_s, 10);
    CHECK(dtlst_s.out.at == 0 && dtlst_s.out.rto == DTLSFL_RTO);
    dtlst_connect(v13);
    had = dtlst_w.bytes;
    dtls_new_path(&dtlst_s, 10);
    dtls_tick(&dtlst_s, dtlst_now += 60000, &dtlst_io);
    CHECK(dtlst_w.bytes == had && dtls_state(&dtlst_s) == DTLS_UP);
  }
}

static usz dtlsph_longest(void) {
  usz n = 0;
  for (usz i = 0; i < dtlst_w.n; i++) {
    n = dtlst_w.len[i] > n ? dtlst_w.len[i] : n;
  }
  return n;
}

/* A path that loses every datagram above mtu. */
static void dtlsph_lose_above(usz mtu) {
  usz n = 0;
  for (usz k = 0; k < dtlst_w.n; k++) {
    if (dtlst_w.len[k] <= mtu) {
      bytes_memcpy(dtlst_w.dg[n], dtlst_w.dg[k], dtlst_w.len[k]);
      dtlst_w.len[n++] = dtlst_w.len[k];
    }
  }
  dtlst_w.n = n;
}

/* 9147-034, 6347-014: on a path for 576-byte packets the client has the
 * flight with the third retransmission, and not before. The fragments join
 * whatever their sizes (RFC 9147 5.5), and the handshake completes. */
static void test_dtls_path_smaller_records(void) {
  DTLSPH_BOTH(v13) {
    dtlsph_flight(v13);
    for (int i = 0; i < 3; i++) {
      CHECK(dtlsph_longest() > DTLSFL_SMALL_MTU);
      CHECK(dtlsph_longest() <= DTLS_MTU);
      dtlsph_lose_above(DTLSFL_SMALL_MTU);
      dtlst_read();
      CHECK(!dtlst_c.cv_ok);
      dtls_tick(&dtlst_s, dtlst_now += 20000, &dtlst_io);
    }
    CHECK(dtlsph_longest() <= DTLSFL_SMALL_MTU);
    dtlst_read();
    CHECK(dtlst_c.cv_ok && dtlst_c.cert_ok);
    dtlsph_answer();
    dtlst_read();
    CHECK(dtls_state(&dtlst_s) == DTLS_UP && dtlst_c.fin_ok);
  }
}

/* A certificate of two large records. */
static u8 dtlsph_cert[1200];

static void dtlsph_big_start(int v13) {
  dtls_cfg c = dtlst_cfg;
  for (usz i = 0; i < sizeof dtlsph_cert; i++) {
    dtlsph_cert[i] = (u8)(i * 7);
  }
  c.cert = wired_span_of(dtlsph_cert, sizeof dtlsph_cert);
  dtlst_start(v13);
  dtls_init(&dtlst_s, &c);
  dtls_set_path(&dtlst_s, 0, 1);
  dtlst_hello();
}

/* The flight's messages as its records carry them now; their length. */
static usz dtlsph_gather(u8 out[DTLSFL_CAP]) {
  static dtlsmsg m;
  dtlsfl_chunk   c;
  dtlsmsg_whole  w;
  u8             b[DTLSMSG_HDR + DTLSFL_FRAG];
  usz            n = 0;
  dtlsmsg_init(&m);
  for (usz k = 0; dtlsfl_get(&dtlst_s.out, k, b, &c); k += c.units) {
    dtlsmsg_frag f  = {0};
    usz          at = 0;
    CHECK(c.n <= (dtlst_s.out.small ? 511u : 1010u));
    CHECK(dtlsmsg_take(wired_span_of(b, c.n), &at, &f));
    CHECK(dtlsmsg_add(&m, &f) == DTLSMSG_KEPT);
    if (dtlsmsg_ready(&m, &w)) {
      bytes_memcpy(out + n, w.raw.p, w.raw.n);
      n += w.raw.n;
      dtlsmsg_pop(&m, 1);
    }
  }
  return n;
}

/* RFC 9147 5.5: no byte of a message changes with the size of its pieces. */
static void test_dtls_path_same_bytes_in_either_size(void) {
  static u8 one[DTLSFL_CAP], two[DTLSFL_CAP];
  DTLSPH_BOTH(v13) {
    usz n;
    dtlsph_big_start(v13);
    n = dtlsph_gather(one);
    CHECK(n > 1400);
    dtlst_s.out.small = 1;
    CHECK(dtlsph_gather(two) == n);
    CHECK(bytes_span_eq(wired_span_of(one, n), wired_span_of(two, n)));
  }
}

/* What an ACK of a large record named is not sent again in small ones, and
 * an ACK of a small one names only its part. */
static void test_dtls_path_acks_across_sizes(void) {
  dtlsfl*      f = &dtlst_s.out;
  dtlsfl_chunk c = {0};
  u8           b[DTLSMSG_HDR + DTLSFL_FRAG];
  usz          k = 0;
  dtlsph_big_start(1);
  while (dtlsfl_get(f, k, b, &c) && b[0] != 11) {
    k += c.units;
  }
  CHECK(c.units == 2 && c.n == DTLSMSG_HDR + DTLSFL_FRAG);
  /* EncryptedExtensions, CertificateRequest, first part of Certificate */
  CHECK(dtlsfl_ack(f, (dtlsack_rn){2, 2}));
  CHECK(dtlsfl_acked(f, k) && dtlsfl_acked(f, k + 1));
  CHECK(!dtlsfl_acked(f, k + 2));
  f->small = 1;
  CHECK(dtlsfl_get(f, k + 1, b, &c) && c.units == 1);
  CHECK(dtls_get24(b + 6) == DTLSFL_UNIT); /* fragment_offset */
  dtlsfl_note(f, k + 2, 1, (dtlsack_rn){2, 90});
  CHECK(dtlsfl_ack(f, (dtlsack_rn){2, 90}));
  CHECK(dtlsfl_acked(f, k + 2) && !dtlsfl_acked(f, k + 3));
}

/* RFC 9147 5.8.3: no more than ten records at a time, in either size, with a
 * certificate like a browser's */
static void test_dtls_path_records_per_flight(void) {
  DTLSPH_BOTH(v13) {
    for (int small = 0; small < 2; small++) {
      dtlst_start(v13);
      dtlst_s.out.small = small;
      dtls_set_path(&dtlst_s, 0, 1);
      dtlst_hello();
      CHECK(dtlst_s.out.sent_n >= 5 && dtlst_s.out.sent_n <= 10);
    }
  }
}

/* RFC 9147 4.4: how large a record of data is, the caller decides; only
 * those may be larger than a handshake's datagrams */
static void test_dtls_path_large_data(void) {
  static u8 b[DTLS_APP_MAX + 1];
  DTLSPH_BOTH(v13) {
    dtlst_connect(v13);
    CHECK(dtls_send(&dtlst_s, wired_span_of(b, DTLS_APP_MAX), &dtlst_io));
    CHECK(dtlst_w.n == 1 && dtlst_w.len[0] <= DTLS_DGRAM_MAX);
    CHECK(dtlst_w.len[0] > DTLS_APP_MAX);
    dtlst_read();
    CHECK(dtlst_c.app_n == DTLS_APP_MAX);
    CHECK(!dtls_send(&dtlst_s, wired_span_of(b, DTLS_APP_MAX + 1), &dtlst_io));
  }
}

void test_dtls_path(void) {
  dtlst_to = 0;
  test_dtls_path_rtt_given();
  test_dtls_path_rtt_late();
  test_dtls_path_valid();
  test_dtls_path_rtt_measured();
  test_dtls_path_rtt_measured12();
  test_dtls_path_rtt_kept_after_loss();
  test_dtls_path_rtt_after_recovery();
  test_dtls_path_longest_timer();
  test_dtls_path_new();
  test_dtls_path_new_backs_off();
  test_dtls_path_new_is_bounded();
  test_dtls_path_new_without_flight();
  test_dtls_path_smaller_records();
  test_dtls_path_same_bytes_in_either_size();
  test_dtls_path_acks_across_sizes();
  test_dtls_path_records_per_flight();
  test_dtls_path_large_data();
}
