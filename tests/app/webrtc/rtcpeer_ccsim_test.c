#include "app/webrtc/peer/rtcpeer_impl.h"
#include "app/webrtc/rtcpeer_fixture.h"
#include "app/webrtc/rtp/rtcp_ccfb.h"
#include "app/webrtc/rtp/rtcp_tcc.h"
#include "common/bytes/util/num.h"

/* A peer that is sent voice and video over a path with a fixed rate, a queue
 * of 200 ms and loss, all with a virtual clock: what the viewer sees. The
 * receiver answers as browsers do: a receiver report each second, NACK, PLI
 * when it cannot decode, and on demand congestion control feedback. */

#define CCSIM_MS 20000 /* most one run takes */
#define CCSIM_PKTS 65536
#define CCSIM_FRAMES (CCSIM_MS / 33 + 2)
#define CCSIM_LINK 4096
#define CCSIM_VOICE 3
#define CCSIM_VIDEO 4

typedef struct {
  u32 ms;     /* length */
  u32 kbps;   /* video of the source */
  u32 cap[3]; /* kbit/s of the path, a third of the time each */
  u32 loss;   /* of 1000 */
  u32 delay;  /* ms one way */
  u32 jitter; /* ms more, at random */
  int fb;     /* RTCSDP_FB_CCFB, RTCSDP_FB_TCC or 0: reports only */
  int chrome; /* as Chrome does: no feedback on voice, each 250 ms */
  int pause;  /* no video in the second third */
  int stall;  /* hub and viewer run 5 ms of every 80, at different times */
} ccsim_cfg;

typedef struct {
  u64 at;
  u32 n;
  u16 seq;
  u16 wide; /* transport-wide number */
  u8  video;
} ccsim_pkt;

typedef struct {
  u64 made;
  u16 parts, got;
  u8  key, part, done; /* part: not all of it was accepted */
} ccsim_frame;

typedef struct {
  u32 shown, frozen_ms, late95, worst; /* frames; ms */
  u32 cuts, keys, voice_lost, voice_late;
  u32 sent, resent; /* video packets */
} ccsim_out;

static ccsim_cfg   ccsim_c;
static ccsim_out   ccsim_o;
static ccsim_pkt   ccsim_link[CCSIM_LINK];
static u32         ccsim_head, ccsim_tail;
static u64         ccsim_free, ccsim_t0; /* link is free, in us */
static u32         ccsim_rand;
static u16         ccsim_of[CCSIM_PKTS]; /* frame of a video packet, plus 1 */
static u8          ccsim_has[CCSIM_PKTS], ccsim_asks[CCSIM_PKTS];
static u64         ccsim_ask_ms[CCSIM_PKTS];
static ccsim_frame ccsim_f[CCSIM_FRAMES];
static u32         ccsim_fn, ccsim_next, ccsim_hist[2000];
static u64         ccsim_shown, ccsim_key_ms, ccsim_pli;
static u32         ccsim_max[2], ccsim_first[2], ccsim_recv[2];
static u8          ccsim_any[2];
static rtcp_cc_log ccsim_log[2];
static u8          ccsim_told;
static u64         ccsim_done; /* ms the source has run */

static u32 ccsim_draw(u32 n) {
  ccsim_rand = ccsim_rand * 1103515245u + 12345u;
  return (ccsim_rand >> 8) % n;
}

static rtcpeer* ccsim_p(void) { return &rtcpet_slots[0]; }

static u32 ccsim_cap(void) {
  return ccsim_c.cap[u64_min((rtcpet_now - ccsim_t0) * 3 / ccsim_c.ms, 2)];
}

/* ---- the path ---- */

static void ccsim_send(void* ctx, const rtcaddr* to, u8 dscp, wired_span dg) {
  u64     us = rtcpet_now * 1000, tx = (dg.n + 28) * 8000 / ccsim_cap();
  rtp_hdr h;
  u16     wide = 0;
  (void)ctx;
  (void)to;
  (void)dscp;
  if (dg.p[0] < 128 || rtp_is_rtcp(dg) || !rtp_parse(dg, &h)) {
    return;
  }
  ccsim_o.sent += h.pt == 96;
  CHECK(
      rtcpeer_cc_tcc_of(&h, 5, &wide) ==
      (ccsim_c.fb == RTCSDP_FB_TCC && (h.pt == 96 || !ccsim_c.chrome)));
  ccsim_free = u64_max(ccsim_free, us);
  if (ccsim_free > us + 200000 || ccsim_draw(1000) < ccsim_c.loss) {
    return;
  }
  ccsim_free += tx;
  CHECK(ccsim_head - ccsim_tail < CCSIM_LINK);
  ccsim_link[ccsim_head++ % CCSIM_LINK] = (ccsim_pkt){
      ccsim_free / 1000 + ccsim_c.delay + ccsim_draw(ccsim_c.jitter + 1),
      (u32)dg.n, h.seq, wide, h.pt == 96};
}

/* ---- the source ---- */

static void ccsim_frame_out(u64 t) {
  static u8    b[WIRED_RTC_PAYLOAD_MAX];
  ccsim_frame* f   = &ccsim_f[ccsim_fn];
  usz          n   = ccsim_c.kbps * 1000 / 8 / 30;
  const u8     k[] = {0x10, 0x10, 0, 0, 0x9d, 1, 0x2a, 0x80, 2, 0xe0, 1};
  f->key           = ccsim_key_ms && t >= ccsim_key_ms;
  f->made          = t;
  n *= f->key ? 6 : 1;
  for (usz off = 0; off < n; off += sizeof b) {
    bytes_memcpy(b, k, sizeof k);
    b[0] = off ? 0 : 0x10;
    b[1] = f->key ? 0x10 : 0x11;
    if (wired_rtc_send_rtp(
            &rtcpet_r, 0, CCSIM_VIDEO, (u32)t * 90, off + sizeof b >= n,
            wired_span_of(b, u64_min(sizeof b, n - off)))) {
      u16 seq         = (u16)(ccsim_p()->g.tx[CCSIM_VIDEO].rtp.seq - 1);
      ccsim_of[seq]   = (u16)(ccsim_fn + 1);
      ccsim_has[seq]  = 0;
      ccsim_asks[seq] = 0;
      f->parts++;
    } else {
      f->part = 1;
    }
  }
  if (f->key) {
    ccsim_key_ms = 0;
    ccsim_o.keys += f->parts != 0;
  }
  ccsim_fn++;
}

static void ccsim_source(u64 t) {
  static u8 v[80];
  if (t % 20 == 0) {
    ccsim_o.voice_lost += !wired_rtc_send_rtp(
        &rtcpet_r, 0, CCSIM_VOICE, (u32)t * 48, 0, wired_span_of(v, 80));
  }
  if (t % 33 == 0 && !(ccsim_c.pause && t * 3 / ccsim_c.ms == 1)) {
    ccsim_frame_out(t);
  }
  if (rtcpet_a.keyreqs && !ccsim_key_ms) {
    ccsim_key_ms = t + 80; /* the way to the sender and back */
  }
  rtcpet_a.keyreqs = 0;
}

/* ---- the viewer ---- */

static void ccsim_show(ccsim_frame* f, u64 t) {
  u64 late = t - f->made;
  f->done  = 1;
  ccsim_o.shown++;
  ccsim_hist[u64_min(late, 1999)]++;
  ccsim_o.worst = (u32)u64_max(ccsim_o.worst, late);
  ccsim_o.frozen_ms += t - ccsim_shown > 200 ? (u32)(t - ccsim_shown) : 0;
  ccsim_shown = t;
}

static int ccsim_whole(const ccsim_frame* f) {
  return f->parts && f->got == f->parts && !f->part;
}

/* Frames in their order; a key frame that is complete is jumped to. */
static void ccsim_decode(u64 t) {
  for (u32 i = ccsim_next; i < ccsim_fn; i++) {
    if (ccsim_f[i].key && ccsim_whole(&ccsim_f[i])) {
      ccsim_next = i;
    }
  }
  while (ccsim_next < ccsim_fn && ccsim_whole(&ccsim_f[ccsim_next])) {
    ccsim_show(&ccsim_f[ccsim_next++], t);
    while (ccsim_next < ccsim_fn && !ccsim_f[ccsim_next].parts &&
           ccsim_next + 1 < ccsim_fn && ccsim_f[ccsim_next + 1].key) {
      ccsim_next++;
    }
  }
}

static void ccsim_count(const ccsim_pkt* k) {
  u32 v = k->video;
  if (!ccsim_any[v]) {
    ccsim_any[v]   = 1;
    ccsim_first[v] = ccsim_max[v] = k->seq;
  }
  ccsim_max[v] +=
      (u16)(k->seq - ccsim_max[v]) < 30000 ? (u16)(k->seq - ccsim_max[v]) : 0;
  ccsim_recv[v]++;
  if (ccsim_c.fb != RTCSDP_FB_TCC) {
    rtcp_cc_on_rtp(&ccsim_log[v], rtcpet_now, k->seq, 0);
  } else if (v || !ccsim_c.chrome) {
    rtcp_cc_on_rtp(&ccsim_log[0], rtcpet_now, k->wide, 0);
  }
}

static void ccsim_arrive(const ccsim_pkt* k, u64 t) {
  ccsim_count(k);
  if (!k->video) {
    return;
  }
  ccsim_o.resent += ccsim_asks[k->seq] != 0;
  if (!ccsim_has[k->seq]) {
    ccsim_has[k->seq] = 1;
    ccsim_f[ccsim_of[k->seq] - 1].got++;
  }
  ccsim_decode(t);
}

/* ---- what it answers ---- */

static void ccsim_say(wired_obuf* o) {
  (void)rtcpeer_begin(ccsim_p());
  rtcpeer_on_rtcp(ccsim_p(), wired_span_of(o->p, o->len));
  rtcpeer_end(ccsim_p());
}

static u32 ccsim_ssrc(int v) {
  return ccsim_p()->g.tx[v ? CCSIM_VIDEO : CCSIM_VOICE].rtp.ssrc;
}

static void ccsim_report(void) {
  u8         b[200];
  wired_obuf o = obuf_of(b, sizeof b);
  rtcp_rb    rb[2];
  for (int v = 0; v < 2; v++) {
    u32 want = ccsim_max[v] - ccsim_first[v] + 1;
    rb[v]    = (rtcp_rb){
        .ssrc    = ccsim_ssrc(v),
        .lost    = (i32)(want - ccsim_recv[v]),
        .max_seq = ccsim_max[v]};
  }
  if (ccsim_any[0] & ccsim_any[1]) {
    (void)rtcp_put_rr(&o, 1000, rb, 2);
    ccsim_say(&o);
  }
}

static void ccsim_ask(u64 t) {
  u8         b[400];
  u16        seq[60];
  usz        n = 0;
  wired_obuf o = obuf_of(b, sizeof b);
  for (u32 s = ccsim_max[1] - 300; s != ccsim_max[1]; s++) {
    u16 q = (u16)s;
    if (n < 60 && ccsim_any[1] && ccsim_of[q] && !ccsim_has[q] &&
        ccsim_asks[q] < 10 &&
        (!ccsim_asks[q] || t >= ccsim_ask_ms[q] + 2 * ccsim_c.delay + 20) &&
        ccsim_of[q] > ccsim_next) {
      ccsim_asks[q]++;
      ccsim_ask_ms[q] = t;
      seq[n++]        = q;
    }
  }
  if (n && rtcp_put_nack(&o, 1000, ccsim_ssrc(1), seq, n)) {
    ccsim_say(&o);
  }
}

/* Nothing was shown for half a second. */
static void ccsim_beg(u64 t) {
  u8         b[60];
  wired_obuf o = obuf_of(b, sizeof b);
  if (t > ccsim_shown + 500 && t > ccsim_pli + 500) {
    ccsim_pli = t;
    (void)rtcp_put_pli(&o, 1000, ccsim_ssrc(1));
    ccsim_say(&o);
  }
}

static void ccsim_cc(void) {
  static u8  b[1200];
  wired_obuf o  = obuf_of(b, sizeof b);
  usz        at = 0;
  if (ccsim_c.fb == RTCSDP_FB_TCC) {
    (void)rtcp_put_tcc(&o, 1000, 1, &ccsim_log[0], &ccsim_told);
  } else {
    (void)rtcp_put_ccfb(
        &o, 1000, rtcpet_now, rtcp_ntp(rtcpet_now), ccsim_log, 2, &at);
  }
  if (o.len) {
    ccsim_say(&o);
  }
}

/* ---- a run ---- */

static int ccsim_awake(u64 t) { return !ccsim_c.stall || t % 80 < 5; }

static void ccsim_hear(u64 t) {
  while (ccsim_tail != ccsim_head &&
         ccsim_link[ccsim_tail % CCSIM_LINK].at <= rtcpet_now) {
    ccsim_arrive(&ccsim_link[ccsim_tail++ % CCSIM_LINK], t);
  }
}

static void ccsim_step(u64 t) {
  while (ccsim_awake(t) && ccsim_done < t) {
    ccsim_source(++ccsim_done);
  }
  if (ccsim_awake(t + 40)) {
    ccsim_hear(t);
  }
  if (t % 1000 == 700) {
    ccsim_report();
  }
  if (ccsim_c.fb && t % (ccsim_c.chrome ? 250 : 100) == 50) {
    ccsim_cc();
  }
  if (t % 10 == 0) {
    ccsim_ask(t);
    ccsim_beg(t);
  }
  if (t % 20 == 0 && ccsim_awake(t)) {
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
  }
}

static u32 ccsim_late(u32 of1000) {
  u32 n = 0, i = 0;
  for (; i < 1999 && n * 1000 < ccsim_o.shown * of1000; i++) {
    n += ccsim_hist[i];
  }
  return i;
}

static void ccsim_run(const ccsim_cfg* c) {
  ccsim_c = *c;
  bytes_memset(&ccsim_o, 0, sizeof ccsim_o);
  bytes_memset(ccsim_f, 0, sizeof ccsim_f);
  bytes_memset(ccsim_of, 0, sizeof ccsim_of);
  bytes_memset(ccsim_hist, 0, sizeof ccsim_hist);
  bytes_memset(ccsim_recv, 0, sizeof ccsim_recv);
  ccsim_any[0] = ccsim_any[1] = 0;
  ccsim_head = ccsim_tail = ccsim_fn = ccsim_next = 0;
  ccsim_shown = ccsim_pli = ccsim_free = ccsim_done = 0;
  ccsim_rand                                        = 7;
  ccsim_key_ms                                      = 1;
  rtcpet_up(rtcpet_all);
  rtcpet_r.cfg.send = ccsim_send;
  for (usz i = 0; i < ccsim_p()->g.line_n; i++) {
    ccsim_p()->g.line[i].fb |= (u8)c->fb;
    ccsim_p()->g.line[i].tcc_ext = c->fb == RTCSDP_FB_TCC ? 5 : 0;
  }
  ccsim_p()->g.line[CCSIM_VOICE].tcc_ext *= !c->chrome;
  ccsim_p()->g.rtt_ms = 2 * c->delay;
  rcrate_rtt(&ccsim_p()->cc.rate, 2 * c->delay + 1);
  ccsim_t0 = rtcpet_now;
  rtcp_cc_init(&ccsim_log[0], ccsim_ssrc(0));
  rtcp_cc_init(&ccsim_log[1], ccsim_ssrc(1));
  for (u64 t = 1; t <= c->ms; t++) {
    rtcpet_now = ccsim_t0 + t;
    ccsim_step(t);
    if (t % 5000 == 0) {
      rtcpet_nominate(&rtcpet_b1, &rtcpet_b1.at);
    }
  }
  ccsim_o.late95 = ccsim_late(950);
}

/* ---- tests ---- */

/* A path with room to spare carries everything, at once, with loss that is
 * not congestion and with jitter (RFC 8834 7.1). */
static void test_ccsim_healthy(void) {
  static const ccsim_cfg c = {
      6000, 400, {3000, 3000, 3000}, 20, 25, 20, RTCSDP_FB_TCC, 0, 0, 0};
  ccsim_run(&c);
  CHECK(ccsim_o.shown + 6 >= ccsim_fn && ccsim_o.keys == 1);
  CHECK(ccsim_o.late95 < 200 && ccsim_o.voice_lost == 0);
  CHECK(rtcpet_r.counts.breakers == 0);
}

/* The path loses more than two thirds of its rate for a third of the time:
 * the video stops at once, comes back with a key frame, and the voice is not
 * touched. Which kind of report says so makes no difference. */
static void test_ccsim_step(int fb) {
  const ccsim_cfg c = {18000, 400, {1500, 250, 1500}, 0, 25, 0, fb, 0, 0, 0};
  ccsim_run(&c);
  CHECK(ccsim_o.shown > ccsim_fn / 3 && ccsim_o.keys >= 2);
  CHECK(ccsim_o.keys < 10 && ccsim_o.voice_lost == 0);
  CHECK(ccsim_next > ccsim_fn * 3 / 4); /* it plays again on the free path */
  CHECK(rtcpet_r.counts.breakers == 0);
}

/* Voice alone for some seconds says nothing about the path: the video has
 * its rate at once when it is back. */
static void test_ccsim_pause(void) {
  static const ccsim_cfg c = {
      12000, 500, {3000, 3000, 3000}, 0, 2, 5, RTCSDP_FB_TCC, 1, 1, 0};
  ccsim_run(&c);
  CHECK(ccsim_o.shown + 9 >= ccsim_fn && ccsim_o.keys <= 2);
  CHECK(rcrate_bps(&ccsim_p()->cc.rate) > 1000000);
}

/* A hub and a viewer that get the processor 5 ms of every 80: that is not a
 * path with a queue, and nothing is left out. */
static void test_ccsim_stall(void) {
  static const ccsim_cfg c = {
      12000, 1000, {9000, 9000, 9000}, 0, 1, 2, RTCSDP_FB_TCC, 1, 0, 1};
  ccsim_run(&c);
  CHECK(ccsim_o.shown + 9 >= ccsim_fn && ccsim_o.keys == 1);
  CHECK(ccsim_o.late95 < 200 && ccsim_o.voice_lost == 0);
}

void test_rtcpeer_ccsim(void) {
  test_ccsim_stall();
  test_ccsim_healthy();
  test_ccsim_pause();
  test_ccsim_step(RTCSDP_FB_TCC);
  test_ccsim_step(RTCSDP_FB_CCFB);
  test_ccsim_step(0);
}
