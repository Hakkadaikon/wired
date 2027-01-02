#include "app/webrtc/dcep/rtcdc.h"

#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/crc/crc32.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "test.h"

/* Data channels, RFC 8831 and RFC 8832. D is the server under test; P is a
 * bare SCTP association that sends whatever the test wants. The bytes of
 * real peers are in sctp_capture_test.c. */

typedef struct {
  u16 sid;
  u32 ppid; /* of D's side: text or not */
  usz n;
  u8  b[600];
} rtcdct_msg;

static rtcdc      rtcdct_d;
static sctp       rtcdct_p;
static u64        rtcdct_now;
static u8         rtcdct_q[2][64][SCTP_MTU]; /* to D, to P */
static usz        rtcdct_qn[2][64];
static usz        rtcdct_qc[2];
static rtcdct_msg rtcdct_dm[64], rtcdct_pm[64]; /* what came to D, to P */
static usz        rtcdct_dn, rtcdct_pn;
static u16        rtcdct_preset[64]; /* resets seen by P */
static usz        rtcdct_presets;
static u16        rtcdct_pasked[64]; /* resets P was asked for */
static usz        rtcdct_pasks;
static u16        rtcdct_opened[64], rtcdct_closed[64];
static usz        rtcdct_opens, rtcdct_closes, rtcdct_ups, rtcdct_downs;
static u8         rtcdct_names[2][RTCDC_NAME_MAX];
static usz        rtcdct_name_n[2];
static u8         rtcdct_last_fl; /* flags of D's last DATA */
static void (*rtcdct_on_msg)(u16 sid);

static const rtcdc_io  rtcdct_io;
static const sctp_io   rtcdct_pio;
static const rtcdc_opt rtcdct_plain;

static wired_span rtcdct_s(const char* s) {
  usz n = 0;
  while (s[n]) {
    n++;
  }
  return wired_span_of((const u8*)s, n);
}

static void rtcdct_push(int to, wired_span p) {
  usz i = rtcdct_qc[to];
  CHECK(i < 64);
  if (i < 64) {
    bytes_memcpy(rtcdct_q[to][i], p.p, p.n);
    rtcdct_qn[to][i] = p.n;
    rtcdct_qc[to]++;
  }
}

static void rtcdct_keep(
    rtcdct_msg* t, usz* n, u16 sid, u32 ppid, wired_span m) {
  CHECK(*n < 64);
  t += *n % 64;
  t->sid  = sid;
  t->ppid = ppid;
  t->n    = m.n;
  bytes_memcpy(t->b, m.p, m.n < 600 ? m.n : 600);
  (*n)++;
}

/* D's callbacks. */
static void rtcdct_send(void* ctx, wired_span p) {
  (void)ctx;
  for (usz at = 12; at + 4 <= p.n;
       at += (be_get_be16(p.p + at + 2) + 3u) & ~3u) {
    if (p.p[at] == 0) {
      rtcdct_last_fl = p.p[at + 1];
    }
  }
  rtcdct_push(1, p);
}
static void rtcdct_up(void* ctx) {
  (void)ctx;
  rtcdct_ups++;
}
static void rtcdct_down(void* ctx, int why) {
  (void)ctx;
  (void)why;
  rtcdct_downs++;
}
static void rtcdct_open(void* ctx, u16 sid, wired_span l, wired_span p) {
  (void)ctx;
  rtcdct_opened[rtcdct_opens++ % 64] = sid;
  bytes_memcpy(rtcdct_names[0], l.p, l.n);
  bytes_memcpy(rtcdct_names[1], p.p, p.n);
  rtcdct_name_n[0] = l.n;
  rtcdct_name_n[1] = p.n;
}
static void rtcdct_msg_in(void* ctx, u16 sid, int text, wired_span m) {
  (void)ctx;
  rtcdct_keep(rtcdct_dm, &rtcdct_dn, sid, (u32)text, m);
  if (rtcdct_on_msg) {
    rtcdct_on_msg(sid);
  }
}
static void rtcdct_close_in(void* ctx, u16 sid) {
  (void)ctx;
  rtcdct_closed[rtcdct_closes++ % 64] = sid;
}
static const rtcdc_io rtcdct_io = {
    0,           rtcdct_send,   rtcdct_up,      rtcdct_down,
    rtcdct_open, rtcdct_msg_in, rtcdct_close_in};

/* P's callbacks. */
static void rtcdct_psend(void* ctx, wired_span p) {
  (void)ctx;
  rtcdct_push(0, p);
}
static void rtcdct_pmsg(void* ctx, u16 sid, u32 ppid, wired_span m) {
  (void)ctx;
  rtcdct_keep(rtcdct_pm, &rtcdct_pn, sid, ppid, m);
}
static void rtcdct_preset_in(void* ctx, u16 sid) {
  (void)ctx;
  rtcdct_preset[rtcdct_presets++ % 64] = sid;
}
static void rtcdct_pup(void* ctx) { (void)ctx; }
static void rtcdct_pdown(void* ctx, int why) {
  (void)ctx;
  (void)why;
}
static void rtcdct_ppart(
    void* ctx, u16 sid, u32 ppid, u32 off, wired_span m, int state) {
  (void)ctx;
  (void)sid;
  (void)ppid;
  (void)off;
  (void)m;
  (void)state;
  CHECK(0); /* nothing here fills its store */
}
static void rtcdct_pask(void* ctx, u16 sid) {
  (void)ctx;
  rtcdct_pasked[rtcdct_pasks++ % 64] = sid;
}
static const sctp_io rtcdct_pio = {
    .send         = rtcdct_psend,
    .on_msg       = rtcdct_pmsg,
    .on_reset     = rtcdct_preset_in,
    .on_up        = rtcdct_pup,
    .on_down      = rtcdct_pdown,
    .on_part      = rtcdct_ppart,
    .on_reset_ask = rtcdct_pask};

static void rtcdct_deliver(int to) {
  static u8 b[64][SCTP_MTU];
  usz       len[64], n = rtcdct_qc[to];
  for (usz i = 0; i < n; i++) {
    len[i] = rtcdct_qn[to][i];
    bytes_memcpy(b[i], rtcdct_q[to][i], len[i]);
  }
  rtcdct_qc[to] = 0;
  for (usz i = 0; i < n; i++) {
    wired_span p = wired_span_of(b[i], len[i]);
    if (to) {
      sctp_on_packet(&rtcdct_p, rtcdct_now, p, &rtcdct_pio);
    } else {
      rtcdc_on_packet(&rtcdct_d, rtcdct_now, p, &rtcdct_io);
    }
  }
}

static void rtcdct_run(u64 ms) {
  for (u64 t = 0; t < ms; t += 10) {
    rtcdct_deliver(0);
    rtcdct_deliver(1);
    rtcdct_now += 10;
    rtcdc_tick(&rtcdct_d, rtcdct_now, &rtcdct_io);
    sctp_tick(&rtcdct_p, rtcdct_now, &rtcdct_pio);
  }
}

static void rtcdct_clear(void) {
  rtcdct_dn = rtcdct_pn = rtcdct_presets = rtcdct_pasks = 0;
  rtcdct_opens = rtcdct_closes = 0;
}

static void rtcdct_join_as(int client) {
  const sctp_cfg cfg = {.local_port = 5000, .remote_port = 5000};
  rtcdct_now         = 1000000;
  rtcdct_qc[0] = rtcdct_qc[1] = 0;
  rtcdct_ups = rtcdct_downs = 0;
  rtcdct_on_msg             = 0;
  CHECK(rtcdc_init(&rtcdct_d, &cfg, client) && sctp_init(&rtcdct_p, &cfg));
  rtcdc_connect(&rtcdct_d, rtcdct_now, &rtcdct_io);
  sctp_connect(&rtcdct_p, rtcdct_now, &rtcdct_pio);
  rtcdct_run(50);
  CHECK(rtcdct_ups == 1);
  rtcdct_clear();
}

static void rtcdct_join(void) { rtcdct_join_as(0); }

static void rtcdct_psay(u16 sid, u32 ppid, const void* p, usz n) {
  const sctp_sendopt o = {.sid = sid, .ppid = ppid};
  CHECK(sctp_send(&rtcdct_p, rtcdct_now, &o, wired_span_of(p, n), &rtcdct_pio));
}

/* P's DATA_CHANNEL_OPEN; the lengths as given, the names as long as l and
 * p are. */
static usz rtcdct_ask(u8* b, u8 type, u32 rel, const char* l, const char* p) {
  wired_span ls = rtcdct_s(l), ps = rtcdct_s(p);
  b[0] = 3;
  b[1] = type;
  be_put_be16(b + 2, 256);
  be_put_be32(b + 4, rel);
  be_put_be16(b + 8, (u16)ls.n);
  be_put_be16(b + 10, (u16)ps.n);
  bytes_memcpy(b + 12, ls.p, ls.n);
  bytes_memcpy(b + 12 + ls.n, ps.p, ps.n);
  return 12 + ls.n + ps.n;
}

static void rtcdct_popen(u16 sid, u8 type, u32 rel) {
  u8 b[64];
  rtcdct_psay(sid, 50, b, rtcdct_ask(b, type, rel, "chat", "v1"));
  rtcdct_run(30);
}

static int rtcdct_dsend(u16 sid, const char* m) {
  return rtcdc_send(&rtcdct_d, rtcdct_now, sid, 1, rtcdct_s(m), &rtcdct_io);
}

static int rtcdct_dopen(const rtcdc_opt* o) {
  return rtcdc_open(
      &rtcdct_d, rtcdct_now, o, rtcdct_s("lab"), rtcdct_s("pr"), &rtcdct_io);
}

static void rtcdct_dclose(u16 sid) {
  rtcdc_close(&rtcdct_d, rtcdct_now, sid, &rtcdct_io);
}

/* The OPEN of sid was refused: no ACK, no channel, its stream reset. */
static int rtcdct_refused(u16 sid) {
  return rtcdct_opens == 0 && rtcdct_pn == 0 && rtcdct_presets == 1 &&
         rtcdct_preset[0] == sid && !rtcdct_dsend(sid, "x");
}

/* 8832-003/009/011/013/014/015/016: accepted, acknowledged on the same
 * stream with PPID 50, ordered. */
static void test_rtcdct_peer_opens(void) {
  static const u8 bare[12] = {3};
  rtcdct_join();
  rtcdct_popen(4, 0x80, 0);
  CHECK(rtcdct_opens == 1 && rtcdct_opened[0] == 4);
  CHECK(bytes_span_eq(
      wired_span_of(rtcdct_names[0], rtcdct_name_n[0]), rtcdct_s("chat")));
  CHECK(bytes_span_eq(
      wired_span_of(rtcdct_names[1], rtcdct_name_n[1]), rtcdct_s("v1")));
  CHECK(rtcdct_pn == 1 && rtcdct_pm[0].sid == 4 && rtcdct_pm[0].ppid == 50);
  CHECK(rtcdct_pm[0].n == 1 && rtcdct_pm[0].b[0] == 2);
  CHECK((rtcdct_last_fl & 4) == 0);
  rtcdct_psay(0, 50, bare, 12); /* no label, no protocol */
  rtcdct_run(30);
  CHECK(rtcdct_opens == 2 && rtcdct_name_n[0] + rtcdct_name_n[1] == 0);
}

/* 8832-005/006/007/008/024, 8831-006/009/017: our messages as the channel
 * asks. */
static void test_rtcdct_channel_types(void) {
  static const struct {
    u8  type, unordered;
    u16 kind;
  } c[] = {{0, 0, 0},    {1, 0, 1},    {2, 0, 2},
           {0x80, 1, 0}, {0x81, 1, 1}, {0x82, 1, 2}};
  rtcdct_join();
  for (u16 i = 0; i < 6; i++) {
    const sctp_txent* e;
    rtcdct_popen((u16)(2 * i), c[i].type, 77);
    CHECK(rtcdct_dsend((u16)(2 * i), "x"));
    CHECK(((rtcdct_last_fl & 4) != 0) == c[i].unordered);
    e = sctp_tx_at(&rtcdct_d.s, rtcdct_d.s.tx_nxt - 1);
    CHECK(e->pr == c[i].kind);
    CHECK(c[i].kind != SCTP_PR_RTX || e->limit == 77);
    CHECK(c[i].kind != SCTP_PR_TTL || e->expire == rtcdct_now + 77);
    rtcdct_run(20);
  }
}

/* 8832-018/019/020/021/022, 8831-022, RFC 8832 7. */
static void test_rtcdct_open_refused(void) {
  static const u8 type[] = {3, 0x7f, 0x83, 0xff};
  u8              b[700];
  usz             n;
  rtcdct_join();
  rtcdct_popen(5, 0, 0); /* our parity */
  CHECK(rtcdct_refused(5));
  for (usz i = 0; i < 4; i++) {
    rtcdct_join();
    rtcdct_popen(4, type[i], 0);
    CHECK(rtcdct_refused(4));
  }
  n = rtcdct_ask(b, 0, 0, "chat", "v1");
  for (usz cut = 1; cut < n; cut++) { /* every shorter message */
    rtcdct_join();
    rtcdct_psay(4, 50, b, cut);
    rtcdct_run(30);
    CHECK(rtcdct_refused(4));
  }
  rtcdct_join();
  rtcdct_psay(4, 50, b, n + 1); /* longer */
  rtcdct_run(30);
  CHECK(rtcdct_refused(4));
  for (usz i = 8; i < 12; i += 2) { /* 65535 and nothing behind */
    rtcdct_join();
    (void)rtcdct_ask(b, 0, 0, "chat", "v1");
    be_put_be16(b + i, 65535);
    rtcdct_psay(4, 50, b, n);
    rtcdct_run(30);
    CHECK(rtcdct_refused(4));
  }
  rtcdct_join();
  b[0] = 9; /* no such DCEP message */
  rtcdct_psay(4, 50, b, n);
  rtcdct_run(30);
  CHECK(rtcdct_refused(4));
}

/* 8832-026: 65535 each does not fit a message; our cap is 256. */
static void test_rtcdct_long_names(void) {
  static u8 b[12 + 2 * 65535];
  for (usz over = 0; over < 2; over++) {
    bytes_memset(b, 'a', sizeof b);
    bytes_memset(b, 0, 12);
    b[0] = 3;
    be_put_be16(b + 8, (u16)(RTCDC_NAME_MAX + over));
    be_put_be16(b + 10, RTCDC_NAME_MAX);
    rtcdct_join();
    rtcdct_psay(4, 50, b, 12 + 2 * RTCDC_NAME_MAX + over);
    rtcdct_run(30);
    CHECK(over ? rtcdct_refused(4) : rtcdct_opens == 1);
  }
  be_put_be16(b + 8, 65535);
  be_put_be16(b + 10, 0);
  rtcdct_join();
  rtcdct_psay(4, 50, b, SCTP_MSG_MAX);
  rtcdct_run(1000);
  CHECK(rtcdct_refused(4) && rtcdct_downs == 0);
  CHECK(
      rtcdc_open(
          &rtcdct_d, rtcdct_now, &rtcdct_plain,
          wired_span_of(b, RTCDC_NAME_MAX + 1), rtcdct_s(""),
          &rtcdct_io) == -1);
}

/* 8832-017, 8831-016: OPEN on a stream in use, theirs or ours. */
static void test_rtcdct_open_twice(void) {
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  rtcdct_clear();
  rtcdct_popen(4, 0, 0);
  CHECK(rtcdct_opens == 0 && rtcdct_pn == 0);
  CHECK(rtcdct_presets == 1 && !rtcdct_dsend(4, "x"));
}

/* 8832-025, 8831-022: user data or unknown PPIDs where nothing is. */
static void test_rtcdct_unused_stream(void) {
  static const u32 ppid[] = {51, 53, 56, 57, 0, 52, 54};
  for (usz i = 0; i < 7; i++) {
    rtcdct_join();
    rtcdct_psay(6, ppid[i], "x", 1);
    rtcdct_run(30);
    CHECK(rtcdct_dn == 0 && rtcdct_refused(6));
  }
  rtcdct_join();
  rtcdct_psay(6, 50, "\002", 1); /* ACK of nothing */
  rtcdct_run(30);
  CHECK(rtcdct_refused(6));
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  rtcdct_psay(4, 52, "x", 1); /* an open channel */
  rtcdct_run(30);
  CHECK(rtcdct_dn == 0 && !rtcdct_dsend(4, "x") && rtcdct_presets == 1);
}

/* 8832-001/004/008/012/023/024: our OPEN on the wire; ordered until the
 * peer was heard. */
static void test_rtcdct_we_open(void) {
  static const u8 want[] = {3, 0x81, 1, 0,   0,   0,   0,   9,  0,
                            3, 0,    2, 'l', 'a', 'b', 'p', 'r'};
  const rtcdc_opt un     = {1, SCTP_PR_RTX, 9, 0};
  const rtcdc_opt rel    = {0, SCTP_PR_NONE, 9, 0};
  rtcdct_join();
  CHECK(rtcdct_dopen(&un) == 1);
  CHECK((rtcdct_last_fl & 4) == 0);
  CHECK(rtcdct_dsend(1, "early") && (rtcdct_last_fl & 4) == 0);
  rtcdct_run(30);
  CHECK(rtcdct_pn == 2 && rtcdct_pm[0].ppid == 50 && rtcdct_pm[0].sid == 1);
  CHECK(bytes_span_eq(
      wired_span_of(rtcdct_pm[0].b, rtcdct_pm[0].n),
      wired_span_of(want, sizeof want)));
  CHECK(rtcdct_opens == 0);
  rtcdct_psay(1, 50, "\002", 1);
  rtcdct_run(30);
  CHECK(rtcdct_opens == 1 && rtcdct_opened[0] == 1);
  CHECK(rtcdct_dsend(1, "late") && (rtcdct_last_fl & 4) == 4);
  rtcdct_clear();
  CHECK(rtcdct_dopen(&rel) == 3);
  rtcdct_run(30);
  CHECK(be_get_be32(rtcdct_pm[1].b + 4) == 0);
  rtcdct_psay(3, 51, "hi", 2); /* any message does as well */
  rtcdct_run(30);
  CHECK(rtcdct_opens == 1 && rtcdct_dn == 1);
  rtcdct_join_as(1);
  CHECK(rtcdct_dopen(&rel) == 0 && rtcdct_dopen(&rel) == 2);
}

/* 8831-018 to 021. */
static void test_rtcdct_messages(void) {
  static const struct {
    int text;
    usz n;
    u32 ppid;
  } c[] = {{1, 3, 51}, {0, 3, 53}, {1, 0, 56}, {0, 0, 57}};
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  rtcdct_clear();
  for (usz i = 0; i < 4; i++) {
    CHECK(rtcdc_send(
        &rtcdct_d, rtcdct_now, 4, c[i].text,
        wired_span_of((const u8*)"abc", c[i].n), &rtcdct_io));
    rtcdct_run(20);
    CHECK(rtcdct_pn == i + 1 && rtcdct_pm[i].ppid == c[i].ppid);
    CHECK(rtcdct_pm[i].n == (c[i].n ? c[i].n : 1));
    CHECK(c[i].n || rtcdct_pm[i].b[0] == 0);
    rtcdct_psay(4, c[i].ppid, "abc", 3);
    rtcdct_run(20);
    CHECK(rtcdct_dn == i + 1 && rtcdct_dm[i].ppid == (u32)c[i].text);
    CHECK(rtcdct_dm[i].n == c[i].n);
  }
  CHECK(!rtcdct_dsend(8, "x"));
}

/* 8832-027: the cap holds, and the association with it. */
static void test_rtcdct_too_many(void) {
  rtcdct_join();
  for (u16 i = 0; i < RTCDC_MAX; i++) {
    rtcdct_popen((u16)(2 * i), 0, 0);
  }
  CHECK(rtcdct_opens == RTCDC_MAX && rtcdct_dopen(&rtcdct_plain) == -1);
  rtcdct_clear();
  for (u16 i = 0; i < 20; i++) {
    rtcdct_popen((u16)(2 * (RTCDC_MAX + i)), 0, 0);
  }
  CHECK(rtcdct_opens == 0 && rtcdct_presets == 20 && rtcdct_pn == 0);
  CHECK(rtcdct_downs == 0 && rtcdct_dsend(0, "x"));
  rtcdct_dclose(0);
  rtcdct_run(20);
  CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, 0, &rtcdct_pio));
  rtcdct_run(30);
  CHECK(rtcdct_closes == 1);
  rtcdct_popen(0, 0, 0);
  CHECK(rtcdct_opens == 1);
}

/* 8831-014, RFC 8832 5.1: the priority goes out in our OPEN, and that of the
 * peer's holds for what we send on its channel. 0 counts as the least. */
static void test_rtcdct_priority(void) {
  static const u16 pri[][2] = {{0, 1}, {128, 128}, {1024, 1024}};
  const rtcdc_opt  high     = {.priority = 512};
  u8               b[64];
  rtcdct_join();
  CHECK(rtcdct_dopen(&high) == 1);
  rtcdct_run(20);
  CHECK(be_get_be16(rtcdct_pm[0].b + 2) == 512);
  CHECK(sctp_stream_find(&rtcdct_d.s, 1)->weight == 512);
  for (u16 i = 0; i < 3; i++) {
    usz n = rtcdct_ask(b, 0, 0, "", "");
    be_put_be16(b + 2, pri[i][0]);
    rtcdct_psay((u16)(2 * i), 50, b, n);
    rtcdct_run(30);
    CHECK(rtcdct_dsend((u16)(2 * i), "x"));
    CHECK(sctp_stream_find(&rtcdct_d.s, (u16)(2 * i))->weight == pri[i][1]);
  }
}

/* RFC 6525 5.2.3, RFC 8831 6.7: the peer asks for our side to be reset: that
 * closes the channel, once its own side is reset too. */
static void test_rtcdct_asked_to_close(void) {
  static const u8 ask[] = {0x13, 0x88, 0x13, 0x88, 0, 0,  0, 0,  0, 0,
                           0,    0,    130,  0,    0, 14, 0, 14, 0, 10};
  u8              b[28] = {0};
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  CHECK(rtcdct_dsend(4, "x"));
  rtcdct_run(30);
  bytes_memcpy(b, ask, sizeof ask);
  be_put_be32(b + 4, rtcdct_d.s.my_tag);
  be_put_be32(b + 20, rtcdct_d.s.rst_peer);
  be_put_be16(b + 24, 4);
  be_put_be32(b + 8, __builtin_bswap32(crc32c_sum(0, wired_span_of(b, 28))));
  rtcdc_on_packet(
      &rtcdct_d, rtcdct_now, wired_span_of(b, sizeof b), &rtcdct_io);
  rtcdct_p.rst_seq++; /* as if P had asked itself */
  CHECK(!rtcdct_dsend(4, "x") && rtcdct_closes == 0);
  rtcdct_run(30);
  CHECK(rtcdct_presets == 1 && rtcdct_preset[0] == 4);
  CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, 4, &rtcdct_pio));
  rtcdct_run(30);
  CHECK(rtcdct_closes == 1 && rtcdct_closed[0] == 4);
}

/* 8831-027/028/029: our close: reset, and closed once both sides are. */
static void test_rtcdct_we_close(void) {
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  CHECK(rtcdct_dsend(4, "last"));
  rtcdct_dclose(4);
  rtcdct_dclose(4);
  CHECK(!rtcdct_dsend(4, "x"));
  rtcdct_run(30);
  CHECK(rtcdct_pn == 2 && rtcdct_presets == 1 && rtcdct_closes == 0);
  rtcdct_psay(4, 51, "late", 4); /* under way when we closed */
  rtcdct_run(30);
  CHECK(rtcdct_dn == 0);
  CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, 4, &rtcdct_pio));
  rtcdct_run(30);
  CHECK(rtcdct_closes == 1 && rtcdct_closed[0] == 4);
  rtcdct_popen(4, 0, 0); /* again, from SSN 0 */
  CHECK(rtcdct_opens == 2 && rtcdct_dsend(4, "x"));
  rtcdct_run(30);
  CHECK(rtcdct_pn == 4);
}

/* 8831-028, 8832-022: the peer's close, of an open channel and of one it
 * never acknowledged. */
static void test_rtcdct_peer_closes(void) {
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  CHECK(rtcdct_dopen(&rtcdct_plain) == 1);
  rtcdct_run(30);
  for (u16 i = 0; i < 2; i++) {
    u16 sid = i ? 1 : 4;
    rtcdct_clear();
    CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, sid, &rtcdct_pio));
    rtcdct_run(30);
    CHECK(rtcdct_closes == 1 && rtcdct_closed[0] == sid);
    CHECK(rtcdct_presets == 1 && rtcdct_preset[0] == sid);
    CHECK(!rtcdct_dsend(sid, "x") && rtcdct_opens == 0);
  }
  CHECK(rtcdct_dopen(&rtcdct_plain) == 1); /* free again */
}

/* The reset of D's side of channel 4 is answered, but that is lost. */
static void rtcdct_answer_lost(void) {
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, 4, &rtcdct_pio));
  for (usz i = 0; i < 10 && !rtcdct_presets; i++) {
    rtcdct_deliver(0);
    rtcdct_deliver(1);
  }
  rtcdct_qc[0] = 0;
  CHECK(rtcdct_presets == 1 && sctp_resetting(&rtcdct_d.s, 4));
  CHECK(!sctp_resetting(&rtcdct_p, 4) && rtcdct_closes == 0);
  rtcdct_clear();
}

/* RFC 8831 6.7, RFC 8832 6: the peer is done with the old channel and opens
 * the next on its stream, while our reset still looks unanswered: one ends,
 * the other begins, and its ACK follows once the stream may be used. */
static void test_rtcdct_reused_stream(void) {
  rtcdct_answer_lost();
  rtcdct_popen(4, 0, 0);
  CHECK(rtcdct_closes == 1 && rtcdct_closed[0] == 4);
  CHECK(rtcdct_opens == 1 && rtcdct_opened[0] == 4);
  rtcdct_psay(4, 51, "new", 3);
  rtcdct_run(30);
  CHECK(rtcdct_dn == 1 && rtcdct_dm[0].n == 3 && rtcdct_pn == 0);
  CHECK(!rtcdct_dsend(4, "x")); /* not yet */
  rtcdct_run(2000);
  CHECK(rtcdct_pn == 1 && rtcdct_pm[0].ppid == 50 && rtcdct_pm[0].b[0] == 2);
  CHECK(rtcdct_dsend(4, "x"));
  rtcdct_run(30);
  CHECK(rtcdct_pn == 2 && rtcdct_closes == 1 && rtcdct_presets == 0);
  CHECK(!(sctp_stream_find(&rtcdct_d.s, 4)->fl & SCTP_ST_AGAIN));
}

/* An OPEN on a stream that the peer has not reset, after we closed it. */
static void test_rtcdct_open_while_closing(void) {
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  rtcdct_clear();
  rtcdct_dclose(4);
  rtcdct_popen(4, 0, 0);
  CHECK(rtcdct_opens == 0 && rtcdct_closes == 0 && rtcdct_pn == 0);
  CHECK(rtcdct_presets >= 1);
}

/* A stream used again where the next OPEN is refused: both ends see it closed.
 */
static void test_rtcdct_reused_refused(void) {
  rtcdct_answer_lost();
  rtcdct_popen(4, 3, 0); /* no such channel type */
  CHECK(rtcdct_closes == 1 && rtcdct_opens == 0);
  rtcdct_run(3000);
  CHECK(rtcdct_presets == 1 && rtcdct_preset[0] == 4 && rtcdct_pn == 0);
}

/* The first two packets to D as one: the chunks of both, and its sum. */
static void rtcdct_join_packets(void) {
  u8* p = rtcdct_q[0][0];
  usz n = rtcdct_qn[0][0], more = rtcdct_qn[0][1] - 12;
  CHECK(rtcdct_qc[0] == 2 && n + more <= SCTP_MTU);
  bytes_memcpy(p + n, rtcdct_q[0][1] + 12, more);
  bytes_memset(p + 8, 0, 4);
  rtcdct_qn[0][0] = n + more;
  rtcdct_qc[0]    = 1;
  be_put_be32(
      p + 8, __builtin_bswap32(crc32c_sum(0, wired_span_of(p, n + more))));
}

/* The answer and the next OPEN in one packet: the ACK leaves at once. */
static void test_rtcdct_reused_at_once(void) {
  u8 b[64];
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, 4, &rtcdct_pio));
  for (usz i = 0; i < 10 && !rtcdct_presets; i++) {
    rtcdct_deliver(0);
    rtcdct_deliver(1);
  }
  rtcdct_clear();
  rtcdct_psay(4, 50, b, rtcdct_ask(b, 0, 0, "chat", "v1"));
  rtcdct_join_packets();
  rtcdct_deliver(0);
  CHECK(rtcdct_closes == 1 && rtcdct_opens == 1 && rtcdct_dsend(4, "x"));
  rtcdct_run(30);
  CHECK(rtcdct_pn == 2 && rtcdct_presets == 0);
}

/* The application closes the new channel before the old reset is answered:
 * the peer gets to know. */
static void test_rtcdct_reused_closed(void) {
  rtcdct_answer_lost();
  rtcdct_popen(4, 0, 0);
  rtcdct_dclose(4);
  rtcdct_run(3000);
  CHECK(rtcdct_presets == 1 && rtcdct_closes == 1);
  CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, 4, &rtcdct_pio));
  rtcdct_run(30);
  CHECK(rtcdct_closes == 2);
}

/* An OPEN that was refused while the peer closed the channel itself; the
 * answer to our reset is lost, and the next OPEN uses the same stream. */
static void test_rtcdct_reused_after_refusal(void) {
  u8 b[64];
  rtcdct_join();
  rtcdct_psay(4, 50, b, rtcdct_ask(b, 3, 0, "chat", "v1"));
  CHECK(sctp_reset_out(&rtcdct_p, rtcdct_now, 4, &rtcdct_pio));
  rtcdct_deliver(0);
  rtcdct_deliver(1);
  rtcdct_qc[0] = 0;
  CHECK(rtcdct_presets == 1 && rtcdct_opens == 0);
  CHECK(sctp_resetting(&rtcdct_d.s, 4) && !sctp_resetting(&rtcdct_p, 4));
  rtcdct_popen(4, 0, 0);
  CHECK(rtcdct_opens == 1);
  rtcdct_run(3000);
  CHECK(rtcdct_pn == 1 && rtcdct_dsend(4, "x") && rtcdct_closes == 0);
}

static void rtcdct_close_now(u16 sid) { rtcdct_dclose(sid); }

static void rtcdct_close_and_open(u16 sid) {
  rtcdct_dclose(sid);
  CHECK(rtcdct_dopen(&rtcdct_plain) != sid);
}

static void rtcdct_end_now(u16 sid) {
  (void)sid;
  sctp_abort(&rtcdct_d.s, rtcdct_now, &rtcdct_pio);
}

/* CVE-2016-1962: closing from inside the receive callback, with more for
 * the channel in the same packet. */
static void test_rtcdct_close_in_callback(void) {
  void (*const act[3])(u16) = {
      rtcdct_close_now, rtcdct_close_and_open, rtcdct_end_now};
  for (usz i = 0; i < 3; i++) {
    rtcdct_join();
    rtcdct_popen(4, 0, 0);
    rtcdct_on_msg = act[i];
    rtcdct_psay(4, 51, "a", 1);
    rtcdct_psay(4, 51, "b", 1);
    rtcdct_run(30);
    CHECK(rtcdct_dn == 1 && !rtcdct_dsend(4, "x"));
    CHECK(rtcdct_downs == (i == 2) && rtcdct_closes == (i == 2));
  }
}

/* 8831-011/012, and the same from this side. */
static void test_rtcdct_association_ends(void) {
  for (usz i = 0; i < 3; i++) {
    rtcdct_join();
    rtcdct_popen(4, 0, 0);
    CHECK(rtcdct_dopen(&rtcdct_plain) == 1);
    if (i == 2) {
      rtcdc_abort(&rtcdct_d, rtcdct_now, &rtcdct_io);
    } else if (i) {
      sctp_abort(&rtcdct_p, rtcdct_now, &rtcdct_pio);
    } else {
      sctp_shutdown(&rtcdct_p, rtcdct_now, &rtcdct_pio);
    }
    rtcdct_run(100);
    CHECK(rtcdct_closes == 2 && rtcdct_downs == 1);
    CHECK(rtcdct_dopen(&rtcdct_plain) == -1 && !rtcdct_dsend(4, "x"));
  }
}

/* Nothing may be opened before the association stands, and an OPEN that
 * finds no room leaves no channel. */
static void test_rtcdct_open_fails(void) {
  static u8      big[SCTP_MSG_MAX];
  const sctp_cfg cfg = {.local_port = 5000, .remote_port = 5000};
  CHECK(rtcdc_init(&rtcdct_d, &cfg, 0));
  CHECK(rtcdct_dopen(&rtcdct_plain) == -1);
  rtcdct_join();
  rtcdct_popen(4, 0, 0);
  for (usz i = 0; i < 2; i++) {
    (void)rtcdc_send(
        &rtcdct_d, rtcdct_now, 4, 0, wired_span_of(big, sizeof big),
        &rtcdct_io);
  }
  CHECK(rtcdct_dopen(&rtcdct_plain) == -1);
  rtcdct_psay(6, 50, "\003\0\0\0\0\0\0\0\0\0\0\0", 12);
  rtcdct_run(1); /* its ACK finds no room */
  CHECK(rtcdct_opens == 2);
  rtcdct_run(3000);
  CHECK(rtcdct_dopen(&rtcdct_plain) == 1);
  {
    usz acks = 0;
    for (usz i = 0; i < rtcdct_pn; i++) {
      acks += rtcdct_pm[i].sid == 6 && rtcdct_pm[i].ppid == 50;
    }
    CHECK(acks == 1);
  }
}

void test_rtcdc(void) {
  test_rtcdct_peer_opens();
  test_rtcdct_channel_types();
  test_rtcdct_open_refused();
  test_rtcdct_long_names();
  test_rtcdct_open_twice();
  test_rtcdct_unused_stream();
  test_rtcdct_we_open();
  test_rtcdct_messages();
  test_rtcdct_too_many();
  test_rtcdct_priority();
  test_rtcdct_asked_to_close();
  test_rtcdct_we_close();
  test_rtcdct_peer_closes();
  test_rtcdct_reused_stream();
  test_rtcdct_reused_refused();
  test_rtcdct_open_while_closing();
  test_rtcdct_reused_at_once();
  test_rtcdct_reused_closed();
  test_rtcdct_reused_after_refusal();
  test_rtcdct_close_in_callback();
  test_rtcdct_association_ends();
  test_rtcdct_open_fails();
}
