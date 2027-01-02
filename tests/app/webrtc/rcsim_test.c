#include "app/webrtc/cc/rcbreak.h"
#include "app/webrtc/cc/rcrate.h"
#include "app/webrtc/cc/rcsent.h"
#include "common/bytes/util/num.h"
#include "test.h"

/* The rate control and the circuit breaker on a simulated path: one queue of
 * fixed capacity and size, a delay, and if asked for random loss, jitter and
 * a TCP flow (Reno, RFC 5681) through the same queue. Everything is drawn
 * from one seed, so a run repeats exactly. Times are in us. */

#define RCSIM_PKT 1100
#define RCSIM_LOG 8192

typedef struct {
  u64 sent, arrives; /* arrives 0 = lost */
  u32 seq;
  int seen; /* by a receiver report */
  int told; /* by feedback */
} rcsim_pkt;

typedef struct {
  /* path */
  u32 bps;
  u32 queue_ms;
  u32 delay_ms;
  u32 jitter_ms;
  u32 loss_pm; /* of 1000 */
  /* ends */
  int ccfb;    /* the browser sends RFC 8888 feedback, else reports */
  u32 offered; /* most the application sends, 0 = all it may */
  int fixed;   /* it ignores the rate */
  int tcp;     /* there is a TCP flow */
} rcsim_cfg;

typedef struct {
  rcsim_cfg cfg;
  u64       now, free_at; /* the queue is empty from free_at on */
  u32       lcg;
  rcrate    c;
  rcbreak   b;
  int       trips;
  rcsim_pkt log[RCSIM_LOG];
  u32       seq, rep_seq; /* next to send; first after the last report */
  u32       old_seq;      /* the same of the report before */
  u32       max_seq, lost, lost_was;
  i64       tokens;
  u64       rep_at, got, last_rep;
  u32       iv_sent;
  /* a report on its way */
  u64       rr_at;
  rctfrc_in rr;
  /* TCP */
  rcsim_pkt tcp[RCSIM_LOG];
  u32       tcp_next, tcp_acked, tcp_cwnd, tcp_thresh; /* cwnd in 1/256 */
  u64       tcp_cut, tcp_got;
} rcsim;

static rcsim rcsim_s;

static u32 rcsim_rnd(u32 n) {
  rcsim_s.lcg = rcsim_s.lcg * 1103515245u + 12345u;
  return (rcsim_s.lcg >> 8) % n;
}

/* When a packet of n octets arrives, 0 = lost. */
static u64 rcsim_send(u32 n) {
  rcsim*           s  = &rcsim_s;
  const rcsim_cfg* g  = &s->cfg;
  u64              at = u64_max(s->now, s->free_at);
  if (rcsim_rnd(1000) < g->loss_pm) {
    return 0;
  }
  if (at - s->now > g->queue_ms * 1000ull) {
    return 0;
  }
  s->free_at = at + (u64)n * 8000000 / g->bps;
  return s->free_at + g->delay_ms * 1000ull +
         (g->jitter_ms ? rcsim_rnd(g->jitter_ms * 1000) : 0);
}

/* ---- the media ---- */

static void rcsim_media(void) {
  rcsim* s    = &rcsim_s;
  u64    rate = rcrate_bps(&s->c);
  if (s->cfg.fixed) {
    rate = s->cfg.offered;
  } else if (s->cfg.offered) {
    rate = u64_min(rate, s->cfg.offered);
  }
  s->tokens += (i64)(rate / 1000);
  s->tokens = s->tokens > 40000 ? 40000 : s->tokens;
  while (s->tokens > 0) {
    s->tokens -= RCSIM_PKT * 8;
    if (rcbreak_open(&s->b, s->now / 1000)) {
      continue;
    }
    s->log[s->seq % RCSIM_LOG] =
        (rcsim_pkt){s->now, rcsim_send(RCSIM_PKT), s->seq, 0, 0};
    s->seq++;
    s->iv_sent++;
    rcbreak_sent(&s->b, s->now / 1000);
  }
}

static int rcsim_limited(void) {
  const rcsim* s = &rcsim_s;
  return !s->cfg.offered || s->cfg.offered > rcrate_bps(&s->c) * 3ull / 4;
}

/* ---- RTCP ---- */

static void rcsim_count(void) {
  rcsim* s = &rcsim_s;
  for (u32 i = s->seq > 4000 ? s->seq - 4000 : 0; i < s->seq; i++) {
    rcsim_pkt* p = &s->log[i % RCSIM_LOG];
    if (p->arrives && p->arrives <= s->now && !p->seen) {
      p->seen    = 1;
      s->max_seq = (u32)u64_max(s->max_seq, i + 1);
      s->got++;
    }
  }
  s->lost = s->max_seq - (u32)s->got;
}

/* A receiver report about the time since the last one, every 0.5 to 1.5 s. */
static void rcsim_rr_make(void) {
  rcsim* s       = &rcsim_s;
  u32    was_max = s->max_seq;
  s->lost_was    = s->lost;
  rcsim_count();
  s->rr = (rctfrc_in){
      .iv   = {s->max_seq - was_max, 0, 0},
      .ms   = (u32)((s->now - s->last_rep) / 1000),
      .size = RCSIM_PKT};
  s->rr.iv.lost = s->lost > s->lost_was
                      ? (u32)u64_min(s->lost - s->lost_was, s->rr.iv.expected)
                      : 0;
  s->last_rep   = s->now;
  s->rr_at      = s->now + s->cfg.delay_ms * 1000ull;
  s->rep_at     = s->now + 500000 + rcsim_rnd(1000000);
}

static u32 rcsim_rtt(void) {
  const rcsim* s = &rcsim_s;
  u64          q = s->free_at > s->now ? s->free_at - s->now : 0;
  return (u32)(2 * s->cfg.delay_ms + q / 1000);
}

static void rcsim_rr_use(void) {
  rcsim*     s = &rcsim_s;
  rcbreak_iv v;
  s->rr.bps = (u32)((u64)s->iv_sent * RCSIM_PKT * 8000 / u64_max(s->rr.ms, 1));
  v         = (rcbreak_iv){
      s->rr.ms, s->iv_sent, s->iv_sent * RCSIM_PKT,
      s->rr.iv.expected ? (u32)(((u64)s->rr.iv.lost << 16) / s->rr.iv.expected)
                        : 0,
      s->c.rtt_ms};
  s->rr.limited = (u8)rcsim_limited();
  rcrate_rtt(&s->c, rcsim_rtt());
  rcrate_interval(&s->c, &s->rr);
  rcbreak_heard(&s->b);
  s->trips += rcbreak_report(&s->b, s->now / 1000, &v, 1000);
  rcrate_most(&s->c, s->b.most_bps);
  s->iv_sent = 0;
  s->rr_at   = 0;
}

/* RFC 8888 feedback every 100 ms; its way back is part of rtt_ms only. */
static void rcsim_ccfb(void) {
  rcsim* s  = &rcsim_s;
  u32    hi = s->rep_seq;
  for (u32 i = s->rep_seq; i < s->seq; i++) {
    const rcsim_pkt* p = &s->log[i % RCSIM_LOG];
    hi                 = p->arrives && p->arrives <= s->now ? i + 1 : hi;
  }
  for (u32 i = s->old_seq; i < hi; i++) {
    rcsim_pkt* p    = &s->log[i % RCSIM_LOG];
    int        here = p->arrives && p->arrives <= s->now;
    if (here && !p->told) {
      p->told = 1;
      rcnada_packet(
          &s->c.nada, s->now / 1000, (i64)(p->sent * 1024 / 1000000),
          (i64)(p->arrives * 1024 / 1000000) + 777777, RCSIM_PKT);
    } else if (!p->told && i < s->rep_seq) { /* missing twice */
      p->told = 1;
      rcnada_lost(&s->c.nada, 1);
    }
  }
  if (hi > s->rep_seq) {
    rcrate_feedback(&s->c, s->now / 1000, rcsim_limited());
  }
  s->old_seq = s->rep_seq;
  s->rep_seq = hi;
}

/* ---- TCP ---- */

static void rcsim_tcp_ack(void) {
  rcsim* s = &rcsim_s;
  while (s->tcp_acked < s->tcp_next) {
    rcsim_pkt* p   = &s->tcp[s->tcp_acked % RCSIM_LOG];
    u64        rtt = 2000ull * s->cfg.delay_ms + 1000ull * s->cfg.queue_ms;
    if (p->arrives && p->arrives + s->cfg.delay_ms * 1000ull > s->now) {
      return;
    }
    if (!p->arrives && p->sent + rtt > s->now) {
      return;
    }
    s->tcp_acked++;
    if (p->arrives) {
      s->tcp_got++;
      s->tcp_cwnd += s->tcp_cwnd < s->tcp_thresh ? 256 : 65536 / s->tcp_cwnd;
    } else if (p->sent >= s->tcp_cut) {
      s->tcp_cwnd   = (u32)u64_max(s->tcp_cwnd / 2, 512);
      s->tcp_thresh = s->tcp_cwnd;
      s->tcp_cut    = s->now;
    }
  }
}

static void rcsim_tcp(void) {
  rcsim* s = &rcsim_s;
  rcsim_tcp_ack();
  while (s->cfg.tcp && s->tcp_next - s->tcp_acked < s->tcp_cwnd / 256) {
    s->tcp[s->tcp_next % RCSIM_LOG] =
        (rcsim_pkt){s->now, rcsim_send(1500), s->tcp_next, 0, 0};
    s->tcp_next++;
  }
}

/* ---- running ---- */

static void rcsim_start(rcsim_cfg cfg) {
  rcsim_s = (rcsim){.cfg = cfg, .lcg = 1, .now = 5000000};
  rcrate_init(&rcsim_s.c);
  rcsim_s.rep_at     = rcsim_s.now + 1000000;
  rcsim_s.last_rep   = rcsim_s.now;
  rcsim_s.tcp_cwnd   = 2560;
  rcsim_s.tcp_thresh = 1u << 30;
}

static void rcsim_ms(void) {
  rcsim* s = &rcsim_s;
  rcsim_media();
  rcsim_tcp();
  if (s->now >= s->rep_at) {
    rcsim_rr_make();
  }
  if (s->rr_at && s->now >= s->rr_at) {
    rcsim_rr_use();
  }
  if (s->cfg.ccfb && s->now % 100000 == 0) {
    rcsim_ccfb();
  }
  rcrate_sent(&s->c, s->now / 1000);
  rcrate_tick(&s->c, s->now / 1000);
  s->now += 1000;
}

/* Run for some seconds. Returns the kbit/s that arrived in them. */
static u32 rcsim_run(u32 sec) {
  rcsim* s   = &rcsim_s;
  u64    was = 0, end = s->now + sec * 1000000ull, from = s->now;
  for (; s->now < end; rcsim_ms()) {
  }
  for (u32 i = s->seq > RCSIM_LOG ? s->seq - RCSIM_LOG : 0; i < s->seq; i++) {
    const rcsim_pkt* p = &s->log[i % RCSIM_LOG];
    was += p->arrives && p->sent >= from;
  }
  return (u32)(was * RCSIM_PKT * 8 / 1000 / sec);
}

/* kbit/s TCP got in the last run of sec seconds. */
static u32 rcsim_tcp_run(u32 sec, u32* ours) {
  u64 was = rcsim_s.tcp_got;
  *ours   = rcsim_run(sec);
  return (u32)((rcsim_s.tcp_got - was) * 12 / sec);
}

/* RFC 8836 2, requirement 1: fills the path, gives way when it narrows and
 * comes back; the breaker leaves a stream alone that does (RFC 8083 4.3). */
static void rcsim_step(int ccfb, u32 least) {
  rcsim_start((rcsim_cfg){
      .bps = 3000000, .queue_ms = 200, .delay_ms = 25, .ccfb = ccfb});
  (void)rcsim_run(15);
  CHECK(rcsim_run(20) > 3000 * least / 100);
  rcsim_s.cfg.bps = 1000000;
  (void)rcsim_run(5);
  CHECK(rcsim_run(25) > 1000 * least / 100);
  CHECK(rcrate_bps(&rcsim_s.c) < 1500000);
  rcsim_s.cfg.bps = 3000000;
  (void)rcsim_run(10);
  CHECK(rcsim_run(20) > 3000 * least / 100);
  CHECK(rcsim_s.trips == 0);
}

/* The queue NADA keeps is short, though 200 ms would fit. */
static void test_rcsim_step(void) {
  rcsim_step(0, 70);
  rcsim_step(1, 95);
  CHECK(rcsim_rtt() < 2 * 25 + 100);
}

/* RFC 4585 7, RFC 8826 4.2: TCP gets its share of the path, and a stream
 * without feedback a fair one, too. Neither stops the other. */
static void test_rcsim_tcp(void) {
  for (int ccfb = 0; ccfb < 2; ccfb++) {
    u32 ours, tcp;
    rcsim_start((rcsim_cfg){
        .bps = 3000000, .queue_ms = 200, .delay_ms = 25, .ccfb = ccfb});
    (void)rcsim_run(20);
    rcsim_s.cfg.tcp = 1;
    (void)rcsim_run(10);
    tcp = rcsim_tcp_run(30, &ours);
    CHECK(tcp > 1000 && tcp + ours > 2700);
    CHECK(ours > (ccfb ? 1200 : 600));
    CHECK(rcsim_s.trips == 0);
  }
}

/* RFC 8083 4.3: a control that gives way is not cut, next to a TCP flow for
 * five minutes, over short and long paths with a queue of up to 400 ms. */
static void test_rcsim_tcp_long(void) {
  static const struct {
    u32 bps, queue_ms, delay_ms;
    int ccfb;
  } path[] = {{1000000, 400, 25, 1},  {3000000, 400, 10, 1},
              {5000000, 400, 25, 1},  {1000000, 200, 100, 1},
              {3000000, 200, 100, 0}, {5000000, 400, 25, 0},
              {5000000, 100, 100, 0}};
  for (usz i = 0; i < sizeof path / sizeof *path; i++) {
    u32 ours, tcp;
    rcsim_start((rcsim_cfg){
        .bps      = path[i].bps,
        .queue_ms = path[i].queue_ms,
        .delay_ms = path[i].delay_ms,
        .ccfb     = path[i].ccfb});
    (void)rcsim_run(20);
    rcsim_s.cfg.tcp = 1;
    (void)rcsim_run(270);
    tcp = rcsim_tcp_run(30, &ours);
    CHECK(rcsim_s.trips == 0);
    CHECK(ours > 200 && tcp > 200);
  }
}

/* Packets that overtake each other, 50 ms of jitter, and 1% of random loss
 * do not starve 2.5 Mbit/s on a path that has room. */
static void test_rcsim_healthy(void) {
  for (int k = 0; k < 4; k++) {
    rcsim_start((rcsim_cfg){
        .bps       = 10000000,
        .queue_ms  = 200,
        .delay_ms  = 10,
        .jitter_ms = k & 1 ? 50 : 20,
        .loss_pm   = k & 1 ? 0 : 10,
        .offered   = 2500000,
        .ccfb      = k / 2});
    (void)rcsim_run(5);
    CHECK(rcsim_run(20) > 2300);
    CHECK(rcsim_s.trips == 0);
  }
}

/* 3% loss at 20 ms: still most of it, without a trip. */
static void test_rcsim_lossy(void) {
  for (int ccfb = 0; ccfb < 2; ccfb++) {
    rcsim_start((rcsim_cfg){
        .bps       = 10000000,
        .queue_ms  = 200,
        .delay_ms  = 10,
        .jitter_ms = 20,
        .loss_pm   = 30,
        .offered   = 2500000,
        .ccfb      = ccfb});
    (void)rcsim_run(5);
    CHECK(rcsim_run(20) > 1700);
    CHECK(rcsim_s.trips == 0);
  }
}

/* RFC 8083 4.3: 3 Mbit/s that no control holds back, on a path that became
 * ten times smaller, is cut within the 15 s the RFC allows; each new try is
 * cut again and the waits grow. */
static void test_rcsim_breaker(void) {
  rcsim_start((rcsim_cfg){
      .bps      = 10000000,
      .queue_ms = 300,
      .delay_ms = 50,
      .offered  = 3000000,
      .fixed    = 1});
  (void)rcsim_run(20);
  CHECK(rcsim_s.trips == 0);
  rcsim_s.cfg.bps = 300000;
  (void)rcsim_run(15);
  CHECK(rcsim_s.trips == 1);
  (void)rcsim_run(60);
  CHECK(rcsim_s.trips >= 2 && rcsim_s.trips <= 4);
  CHECK(rcsim_s.b.stop_ms >= 20000);
}

void test_rcsim(void) {
  test_rcsim_step();
  test_rcsim_tcp();
  test_rcsim_tcp_long();
  test_rcsim_healthy();
  test_rcsim_lossy();
  test_rcsim_breaker();
}
