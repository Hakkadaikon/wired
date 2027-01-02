/* The WebRTC bridge in the server: --webrtc's flags (cli/chatcfg_rtc.c), the
 * hub's wrapped io (srv/chatsrv_rtcio.c), the run's hooks with the real peer
 * layer (srv/chatsrv_rtc.c) and the HTTP/3 answers (srv/chatsrv_http.c). */
#include "app/http3/server/qxsrv/qxsrv.h"
#include "chatrtc_fixture.h"

/* The session's value, a newline and the answer. */
_Static_assert(
    2 * CHATRTC_KEY_LEN + 1 + RTCSDP_ANSWER_MAX <= QXSRV_POST_OUT,
    "every answer fits the TCP side");

/* 1 when the NUL-terminated hay contains needle. */
static int csr_has(const char* hay, const char* needle) {
  wired_span h = wired_span_cstr(hay), n = wired_span_cstr(needle);
  for (usz i = 0; i + n.n <= h.n; i++) {
    if (bytes_span_eq(bytes_sub(h, i, i + n.n), n)) {
      return 1;
    }
  }
  return 0;
}

/* --- flags --- */

static chatcfg csr_cfg;

static void csr_parse(int argc, char** argv) {
  csr_cfg           = (chatcfg){0};
  csr_cfg.qmux_port = 4433;
  csr_cfg.opt.port  = 4433;
  chatcfg_rtc(argc, argv, &csr_cfg);
}

static int csr_ip_is(u8 a, u8 b, u8 c, u8 d) {
  const u8 want[4] = {a, b, c, d};
  return bytes_span_eq(
      wired_span_of(csr_cfg.rtc_ip, 4), wired_span_of(want, 4));
}

static void test_chatcfg_rtc_flags(void) {
  char* none[] = {"s", 0, 0};
  char* flag[] = {"s", "--webrtc", "--webrtc-ip", "192.0.2.7", 0, 0};
  char* env[]  = {"s",
                  0,
                  "WIRED_WEBRTC=1",
                  "WIRED_WEBRTC_IP=192.0.2.8",
                  "WIRED_WEBRTC_STUN=1",
                  0};
  char* lo[]   = {"s", "--webrtc-loopback", 0, 0};
  char* off[]  = {"s", "--webrtc-stun", 0, "WIRED_WEBRTC=0", 0};
  csr_parse(1, none);
  CHECK(!csr_cfg.rtc && !csr_cfg.rtc_stun);
  csr_parse(4, flag);
  CHECK(csr_cfg.rtc && !csr_cfg.rtc_stun && csr_ip_is(192, 0, 2, 7));
  csr_parse(1, env);
  CHECK(csr_cfg.rtc && csr_cfg.rtc_stun && csr_ip_is(192, 0, 2, 8));
  csr_parse(2, off);
  CHECK(!csr_cfg.rtc && csr_cfg.rtc_stun);
  CHECK(!csr_cfg.rtc_loopback);
  csr_parse(2, lo);
  CHECK(csr_cfg.rtc_loopback && !csr_cfg.rtc);
  CHECK(chatcfg_rtc_env_ok("0") && !chatcfg_rtc_env_ok("yes"));
  CHECK(!chatcfg_rtc_env_ok("") && !chatcfg_rtc_ip("1.2.3", &csr_cfg));
}

static void test_chatcfg_rtc_default_ip(void) {
  chatcfg c = {.opt.run.bind_ipv4 = {10, 0, 0, 1}, .san_ipv4 = {10, 0, 0, 2}};
  CHECK(chatcfg_rtc_ip(0, &c) && c.rtc_ip[3] == 1);
  c.have_san_ipv4 = 1;
  CHECK(chatcfg_rtc_ip(0, &c) && c.rtc_ip[3] == 2);
}

/* --webrtc-ip6, beside an IPv4 address or alone. */
static void test_chatcfg_rtc_ip6(void) {
  static const u8 want[16] = {0x20, 1, 0xd, 0xb8, [15] = 7};
  char* flag[] = {"s", "--webrtc", "--webrtc-ip6", "2001:db8::7", 0, 0};
  char* env[]  = {"s", 0, "WIRED_WEBRTC=1", "WIRED_WEBRTC_IP6=2001:db8::7", 0};
  csr_parse(4, flag);
  CHECK(bytes_span_eq(RTX_SPAN(csr_cfg.rtc_ip6), RTX_SPAN(want)));
  CHECK(csr_ip_is(0, 0, 0, 0));
  csr_parse(1, env);
  CHECK(bytes_span_eq(RTX_SPAN(csr_cfg.rtc_ip6), RTX_SPAN(want)));
  CHECK(!chatcfg_rtc_ip6("192.0.2.1", &csr_cfg));
  CHECK(!chatcfg_rtc_ip6("[2001:db8::7]", &csr_cfg));
  CHECK(!chatcfg_rtc_ip6("", &csr_cfg) && chatcfg_rtc_ip6(0, &csr_cfg));
}

static int csr_err_has(const chatcfg* c, const char* word) {
  const char* e = chatcfg_rtc_error(c);
  return e && csr_has(e, word);
}

static void test_chatcfg_rtc_errors(void) {
  chatcfg c = {.rtc = 1, .qmux_port = 1, .rtc_ip = {1, 2, 3, 4}};
  CHECK(chatcfg_rtc_error(&c) == 0);
  c.qmux_port = 0;
  CHECK(csr_err_has(&c, "--qmux-port"));
  c.rtc      = 0; /* STUN alone needs neither */
  c.rtc_stun = 1;
  CHECK(chatcfg_rtc_error(&c) == 0);
  c.opt.kind = WIRED_SRVDRIVER_WORKERS;
  CHECK(csr_err_has(&c, "single process"));
  c.opt.kind = WIRED_SRVDRIVER_THREADS;
  CHECK(csr_err_has(&c, "single process"));
  c.opt.kind = WIRED_SRVDRIVER_XDP;
  CHECK(chatcfg_rtc_error(&c) == 0);
  c = (chatcfg){.rtc = 1, .qmux_port = 1};
  CHECK(csr_err_has(&c, "--webrtc-ip"));
  c = (chatcfg){.rtc = 1, .qmux_port = 1, .rtc_ip = {127, 0, 0, 1}};
  CHECK(csr_err_has(&c, "--webrtc-loopback"));
  c.rtc_loopback = 1;
  CHECK(chatcfg_rtc_error(&c) == 0);
  c = (chatcfg){.rtc = 1, .qmux_port = 1, .rtc_ip6 = {[15] = 1}};
  CHECK(csr_err_has(&c, "--webrtc-loopback"));
  c.rtc_loopback = 1;
  CHECK(chatcfg_rtc_error(&c) == 0);
  c.opt.run.bind_ipv4[0] = 10; /* an IPv4 socket */
  CHECK(csr_err_has(&c, "--bind"));
  c = (chatcfg){.rtc = 1, .qmux_port = 1, .rtc_ip6 = {0x20, 1, [15] = 1}};
  CHECK(chatcfg_rtc_error(&c) == 0);
  c = (chatcfg){.opt.kind = WIRED_SRVDRIVER_WORKERS};
  CHECK(chatcfg_rtc_error(&c) == 0);
}

/* --- the io table --- */

static usz               csr_base_calls;
static wired_wt_session* csr_base_s;
#define CSR_BASE(name, ret, args, res) \
  static ret csr_base_##name args {    \
    csr_base_calls++;                  \
    csr_base_s = s;                    \
    return res;                        \
  }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
CSR_BASE(bidi, i64, (wired_wt_session * s, wired_span d), 41)
CSR_BASE(send, int, (wired_wt_session * s, u64 i, wired_span d, int f), 1)
CSR_BASE(uni, i64, (wired_wt_session * s, wired_span d), 42)
CSR_BASE(open, i64, (wired_wt_session * s, wired_span d), 43)
CSR_BASE(fin, int, (wired_wt_session * s, u64 i), 1)
CSR_BASE(reset, int, (wired_wt_session * s, u64 i, u32 c), 1)
CSR_BASE(uni2, i64, (wired_wt_session * s, wired_span h, wired_span b), 44)
CSR_BASE(dgram, int, (wired_wt_session * s, wired_span d), 1)
CSR_BASE(hold, int, (wired_wt_session * s, u64 i, int h), 0)
CSR_BASE(budget, usz, (wired_wt_session * s), 45)
CSR_BASE(close, int, (wired_wt_session * s, u32 c, wired_span w), 1)
CSR_BASE(reply, int, (wired_wt_session * s, u64 i, wired_span d), 1)
CSR_BASE(prio, int, (wired_wt_session * s, u64 i, u8 u), 0)
CSR_BASE(stop, int, (wired_wt_session * s, u64 i, u32 c), 0)
CSR_BASE(kbps, u64, (wired_wt_session * s), 46)
CSR_BASE(sched, int, (wired_wt_session * s, u64 i, const wired_wt_sched* k), 0)
CSR_BASE(inflight, int, (wired_wt_session * s, u64 i), 1)
CSR_BASE(unsent, u64, (wired_wt_session * s, u64 i), 47)
CSR_BASE(rtt, u64, (wired_wt_session * s), 48)
CSR_BASE(sent, u64, (wired_wt_session * s), 49)
#pragma clang diagnostic pop

static const wired_moqt_io csr_base = {
    csr_base_bidi,     csr_base_send,   csr_base_uni,   csr_base_open,
    csr_base_fin,      csr_base_reset,  csr_base_uni2,  csr_base_dgram,
    csr_base_hold,     csr_base_budget, csr_base_close, csr_base_reply,
    csr_base_prio,     csr_base_stop,   csr_base_kbps,  csr_base_sched,
    csr_base_inflight, csr_base_unsent, csr_base_rtt,   csr_base_sent};

/* Every op once on s; a digit per op with what it returned. */
static void csr_ops(const wired_moqt_io* io, wired_wt_session* s, i64* r) {
  static const u8 b[] = {0x50, 99, 1, 0};
  wired_span      d   = wired_span_of(b, sizeof b);
  r[0]                = io->open_bidi_stream(s, d);
  r[1]                = io->stream_send(s, 7, d, 0);
  r[2]                = io->send_uni(s, d);
  r[3]                = io->open_uni_stream(s, d);
  r[4]                = io->stream_fin(s, 7);
  r[5]                = io->stream_reset(s, 7, 0);
  r[6]                = io->send_uni2(s, d, d);
  r[7]                = io->send_datagram(s, d);
  r[8]                = io->stream_hold(s, 7, 1);
  r[9]                = (i64)io->send_budget(s);
  r[10]               = io->stream_reply_open(s, 7, d);
  r[11]               = io->stream_priority(s, 7, 1);
  r[12]               = io->stream_stop(s, 7, 1);
  r[13]               = (i64)io->est_kbps(s);
  r[14]               = io->stream_sched(s, 7, 0);
  r[15]               = io->stream_inflight(s, 7);
  r[16]               = (i64)io->stream_unsent(s, 7);
  r[17]               = (i64)io->min_rtt_ms(s);
  r[18]               = (i64)io->bytes_sent(s);
  r[19]               = io->close_session(s, 5, d);
}

/* Each op of another session reaches the table below with its result, none
 * of a bridge session does. */
static void test_chatsrv_rtcio(void) {
  static const i64 native[20] = {41, 1, 42, 43, 1, 1, 44, 1,  0,  45,
                                 1,  0, 0,  46, 0, 1, 47, 48, 49, 1};
  static const i64 ours[20]   = {-1, 1, 103, 107, 1, 1, 111, 1, 1,  -1,
                                 1,  1, 1,   0,   1, 0, 0,   0, 28, 1};
  wired_moqt_io    io         = csr_base;
  i64              r[20];
  rtx_init(0);
  chatrtc_sess* s = rtx_join(1, 3);
  s->hub_uni      = 103;
  s->sent         = 0;
  chatsrv_rtcio_wrap(&io, &rtx_c);
  csr_base_calls = 0;
  csr_ops(&io, CHR_S(1), r);
  CHECK(csr_base_calls == 20 && csr_base_s == CHR_S(1));
  for (usz i = 0; i < 20; i++) {
    CHECK(r[i] == native[i]);
  }
  csr_base_calls = 0;
  csr_ops(&io, chatrtc_wt(s), r);
  CHECK(csr_base_calls == 0);
  for (usz i = 0; i < 20; i++) {
    CHECK(r[i] == ours[i]);
  }
  CHECK(s->shut && s->code == 5);
}

/* --- the run --- */

static wired_srvrun_opt csr_run;
static u8               csr_b[RTCSDP_ANSWER_MAX];
static wired_obuf       csr_out = {csr_b, sizeof csr_b, 0};

/* A server with room A, the clock of the run being the real one: the room,
 * created near 0, must not end on a host that has been up for hours. */
static void csr_start(int rtc, int stun) {
  rtx_init(0);
  rtx_v.gate.rooms.lifetime_ms = (u64)-1;
  rtx_v.goaway_uri             = "";
  csr_run                      = (wired_srvrun_opt){0};
  csr_cfg                      = (chatcfg){
      .rtc = rtc, .rtc_stun = stun, .rtc_ip = {192, 0, 2, 9}, .opt.port = 4433};
  csr_run.on_step = chatsrv_on_step;
  chatsrv_rtc_setup(&rtx_v, &csr_run, &csr_cfg);
}

static u16 csr_post(int id, wired_span body, const char** ctype) {
  wired_post_req rq = {.target = rtx_target(id), .body = body};
  return csr_run.on_post(csr_run.on_post_ctx, &rq, &csr_out, ctype);
}

static int csr_answer_has(const char* what) {
  csr_b[csr_out.len] = 0;
  return csr_has((const char*)csr_b, what);
}

static void test_chatsrv_rtc_off(void) {
  csr_start(0, 0);
  CHECK(!csr_run.on_udp && !csr_run.qmux_post_path && !csr_run.on_post);
  CHECK(csr_run.on_step == chatsrv_on_step && !chatsrv_rtc_on());
  csr_start(0, 1);
  CHECK(csr_run.on_udp && !csr_run.qmux_post_path);
  CHECK(csr_run.on_step == chatsrv_rtc_on_step); /* for its log line */
}

/* Without the flags the run's options and the hub stay octet for octet what
 * they were without the bridge, so nothing of it runs for the others: no
 * datagram is taken from QUIC (on_udp 0: srvrun_udp_test.c), no path
 * answers, no step is wrapped. Peers and bridge stay untouched memory. */
static void test_chatsrv_rtc_off_changes_nothing(void) {
  static wired_srvrun_opt was;
  static wired_moqt_io    io;
  static const u8         zero[4096];
  rtx_init(0);
  rtx_v.hub.io = csr_base;
  bytes_memset(&chatsrv_rtc_one, 0, sizeof chatsrv_rtc_one);
  bytes_memset(&csr_cfg, 0, sizeof csr_cfg);
  bytes_memset(&csr_run, 0, sizeof csr_run);
  csr_run.on_step = chatsrv_on_step;
  bytes_memcpy(&was, &csr_run, sizeof was);
  bytes_memcpy(&io, &rtx_v.hub.io, sizeof io);
  chatsrv_rtc_setup(&rtx_v, &csr_run, &csr_cfg);
  CHECK(ct_diffn((u8*)&was, (u8*)&csr_run, sizeof was) == 0);
  CHECK(ct_diffn((u8*)&io, (u8*)&rtx_v.hub.io, sizeof io) == 0);
  for (usz i = 0; i < CHATRTC_PEERS; i++) {
    CHECK(ct_diffn((u8*)&chatsrv_rtc_one.slots[i], zero, sizeof zero) == 0);
  }
}

static void test_chatsrv_rtc_joins(void) {
  const char* ctype = 0;
  csr_start(1, 0);
  CHECK(csr_run.on_udp && wired_cstr_eq(csr_run.qmux_post_path, "/rtc"));
  CHECK(csr_post(1, rtx_offer_body("", 3, 6, 1), &ctype) == 200);
  CHECK(wired_cstr_eq(ctype, "text/plain") && csr_b[32] == '\n');
  CHECK(csr_answer_has("192.0.2.9 4433 typ host"));
  CHECK(csr_answer_has("a=ice-lite") && csr_answer_has("m=video 4433"));
  CHECK(csr_answer_has("m=application 4433") && !csr_answer_has("m=video 0"));
  CHECK(rtx_v.sessions_live == 1);
  CHECK(csr_post(1, rtx_offer_body("", 3, 6, 1), &ctype) == 403);
  CHECK(wired_cstr_eq(ctype, "text/plain") && csr_answer_has("id-taken"));
  CHECK(rtx_v.sessions_live == 1 && rtx_v.sessions_closed == 1);
}

/* The run's --no-df reaches the peers. */
static void test_chatsrv_rtc_no_df(void) {
  for (int no_df = 0; no_df < 2; no_df++) {
    csr_start(1, 0);
    csr_cfg.opt.run.no_df = no_df;
    chatsrv_rtc_setup(&rtx_v, &csr_run, &csr_cfg);
    CHECK(chatsrv_rtc_one.rtc.cfg.no_df == no_df);
  }
}

static usz csr_at(wired_span b, const char* what) {
  wired_span w = wired_span_cstr(what);
  usz        i = 0;
  while (i + w.n < b.n && !bytes_span_eq(bytes_sub(b, i, i + w.n), w)) {
    i++;
  }
  return i;
}

/* Posts a later offer with these sections, version ver of its description
 * and ICE user name ufrag, under the value of the last 200. */
static u16 csr_again(const char* kinds, char ver, char ufrag) {
  const char*    ctype;
  char           key[33] = {0};
  wired_post_req rq      = {.target = wired_span_cstr("/rtc?again=1")};
  wired_span     b;
  u8*            at; /* the fixture's own buffer */
  bytes_memcpy(key, csr_b, 32);
  b                                  = rtx_offer_of(key, kinds);
  at                                 = (u8*)b.p;
  rq.body                            = b;
  at[csr_at(b, "o=- 1 ") + 6]        = (u8)ver;
  at[csr_at(b, "a=ice-ufrag:") + 15] = (u8)ufrag;
  csr_out.len                        = 0;
  return csr_run.on_post(csr_run.on_post_ctx, &rq, &csr_out, &ctype);
}

/* Through the real peers: RFC 9429 5.2.2 and RFC 8839 4.4.1.1.1. The seat
 * stays taken by the same session throughout. */
static void test_chatsrv_rtc_again(void) {
  const char* ctype;
  csr_start(1, 0);
  CHECK(csr_post(1, rtx_offer_body("", 1, 0, 1), &ctype) == 200);
  CHECK(!csr_answer_has("m=video"));
  CHECK(csr_again("ADVva", '3', 'd') == 200); /* behind the data channel */
  CHECK(csr_b[32] == '\n' && csr_answer_has("m=video 4433"));
  CHECK(csr_again("ADVva", '4', 'e') == 200); /* ICE restart */
  CHECK(csr_again("ADVya", '5', 'e') == 200); /* one stopped */
  CHECK(csr_answer_has("m=video 0"));
  CHECK(rtx_v.sessions_live == 1 && rtx_v.sessions_closed == 0);
}

/* What the peers refuse changes nothing: the next good offer is taken. */
static void test_chatsrv_rtc_again_refused(void) {
  const char* ctype;
  u8          key[33];
  csr_start(1, 0);
  CHECK(csr_post(1, rtx_offer_body("", 1, 1, 1), &ctype) == 200);
  bytes_memcpy(key, csr_b, 33);
  CHECK(csr_again("A", '3', 'd') == 400); /* fewer sections */
  CHECK(csr_answer_has("bad-offer"));
  bytes_memcpy(csr_b, key, 33);
  CHECK(csr_again("AVD", '3', 'e') == 200);
  csr_b[0] ^= 1;
  CHECK(csr_again("AVD", '4', 'e') == 404);
  CHECK(rtx_v.sessions_live == 1);
}

/* One candidate of each family that is configured, IPv6 first. */
static void test_chatsrv_rtc_ip6(void) {
  const char* ctype = 0;
  csr_start(0, 0);
  csr_cfg.rtc = 1;
  bytes_memcpy(csr_cfg.rtc_ip6, (u8[16]){0x20, 1, 0xd, 0xb8, [15] = 7}, 16);
  chatsrv_rtc_setup(&rtx_v, &csr_run, &csr_cfg);
  CHECK(csr_post(1, rtx_offer_body("", 3, 6, 1), &ctype) == 200);
  CHECK(csr_answer_has("192.0.2.9 4433 typ host"));
  CHECK(csr_answer_has("2130706431 2001:DB8:0:0:0:0:0:7 4433 typ host"));
  csr_start(0, 0);
  csr_cfg.rtc = 1;
  bytes_memset(csr_cfg.rtc_ip, 0, 4);
  bytes_memcpy(csr_cfg.rtc_ip6, (u8[16]){0x20, 1, 0xd, 0xb8, [15] = 7}, 16);
  chatsrv_rtc_setup(&rtx_v, &csr_run, &csr_cfg);
  CHECK(csr_post(1, rtx_offer_body("", 3, 6, 1), &ctype) == 200);
  CHECK(csr_answer_has("c=IN IP6 2001:DB8:0:0:0:0:0:7"));
  CHECK(!csr_answer_has("IP4 192") && !csr_answer_has("0.0.0.0 4433"));
}

/* A browser that never comes: its seat is free 10 s later, its peer too. */
static void test_chatsrv_rtc_silent(void) {
  const char* ctype;
  u64         t = 0; /* stays ahead of the POSTs' own clock */
  csr_start(1, 0);
  for (int i = 0; i < 3; i++) {
    CHECK(csr_post(1, rtx_offer_body("", 3, 6, 1), &ctype) == 200);
    t = u64_max(t, clock_mono_ms());
    csr_run.on_step(csr_run.on_step_ctx, t + 9000);
    CHECK(rtx_v.sessions_live == 1);
    t += 10100;
    csr_run.on_step(csr_run.on_step_ctx, t);
    CHECK(rtx_v.sessions_live == 0 && !chatsrv_rtc_one.slots[0].used);
  }
}

static void csr_udp(const u8* from, wired_span d) {
  static u8 b[64];
  sockaddr  sa = {.family = WIRED_AF_INET6, .port_be = 0x3930};
  bytes_memcpy(sa.addr, from, 16);
  bytes_memcpy(b, d.p, d.n);
  csr_run.on_udp(csr_run.on_udp_ctx, 5000, &sa, wired_mspan_of(b, d.n));
}

/* 200 answers a second, whoever asks; an ICE check is the peers'. */
static void test_chatsrv_rtc_stun(void) {
  static const u8 from[16] = {[10] = 0xff, 0xff, 192, 0, 2, 1};
  static const u8 ask[20]  = {0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1};
  static const u8 dtls[20] = {22, 0xfe, 0xfd};
  csr_start(1, 1);
  chatsrv_rtc_one.stun_rate     = (tokbucket){0};
  chatsrv_rtc_one.stun_answered = chatsrv_rtc_one.stun_dropped = 0;
  for (int i = 0; i < 300; i++) {
    csr_udp(from, RTX_SPAN(ask));
  }
  CHECK(chatsrv_rtc_one.stun_rate.milli == 0);
  CHECK(chatsrv_rtc_one.stun_answered == 200);
  CHECK(chatsrv_rtc_one.stun_dropped == 100);
  CHECK(chatsrv_rtc_one.rtc.counts.stray == 0);
  csr_udp(from, RTX_SPAN(dtls));
  CHECK(chatsrv_rtc_one.rtc.counts.stray == 1);
  csr_start(1, 0); /* without --webrtc-stun nothing is answered */
  csr_udp(from, RTX_SPAN(ask));
  CHECK(chatsrv_rtc_one.stun_rate.milli == 0);
}

/* --- STUN alone, as its own process --- */

#define CSR_PORT 47673
#define CSR_CLIENT 47674 /* 0xba3a */

static struct {
  i64 fd;
  int step;
  int got;     /* answers read */
  int bad;     /* of them: not for this client */
  u64 flooded; /* when the 300 were asked, 0: not yet */
} csr_net;

/* RFC 8489 5, 14.2: success response, the magic cookie, the transaction id
 * asked with, XOR-MAPPED-ADDRESS: IPv4, port 0xba3a ^ 0x2112, 127.0.0.1 ^
 * 0x2112a442. */
static const u8 csr_stun_is[32]  = {1, 1,  0,    12,   0x21, 0x12, 0xa4, 0x42,
                                    1, 2,  3,    4,    5,    6,    7,    8,
                                    9, 10, 11,   12,   0,    0x20, 0,    8,
                                    0, 1,  0x9b, 0x28, 0x5e, 0x12, 0xa4, 0x43};
static const u8 csr_stun_ask[20] = {0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1,  2,
                                    3, 4, 5, 6, 7,    8,    9,    10,   11, 12};

static void csr_net_read(void) {
  u8  b[64];
  i64 n;
  while (poll_wait_readable(csr_net.fd, 0) > 0) {
    n = wired_udp_recv(csr_net.fd, wired_mspan_of(b, sizeof b));
    csr_net.got++;
    csr_net.bad += !bytes_span_eq(
        wired_span_of(b, (usz)n), wired_span_of(csr_stun_is, 32));
  }
}

/* One client: a DTLS and an RTP datagram and one question over loopback,
 * then, with its answer, 300 questions within one and the same ms. */
static void csr_net_step(void* ctx, u64 now_ms) {
  static const u8 dtls[20] = {22, 0xfe, 0xfd}, rtp[20] = {0x80, 111};
  sockaddr        srv, me;
  csr_run.on_step(ctx, now_ms);
  wired_udp_addr(&srv, CSR_PORT, (const u8[4]){127, 0, 0, 1});
  wired_udp_addr(&me, CSR_CLIENT, (const u8[4]){127, 0, 0, 1});
  csr_net_read();
  if (++csr_net.step == 1) {
    wired_udp_send(csr_net.fd, &srv, RTX_SPAN(dtls));
    wired_udp_send(csr_net.fd, &srv, RTX_SPAN(rtp));
    wired_udp_send(csr_net.fd, &srv, RTX_SPAN(csr_stun_ask));
  }
  if (csr_net.got == 1 && !csr_net.flooded) {
    csr_net.flooded           = now_ms;
    chatsrv_rtc_one.stun_rate = (tokbucket){0};
    for (int i = 0; i < 300; i++) {
      u8 b[20];
      bytes_memcpy(b, csr_stun_ask, 20);
      csr_run.on_udp(csr_run.on_udp_ctx, now_ms, &me, wired_mspan_of(b, 20));
    }
  }
  if ((csr_net.flooded && now_ms > csr_net.flooded + 300) ||
      csr_net.step > 2000) {
    __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  }
}

static int csr_zero(const void* p, usz n) {
  u8 any = 0;
  for (usz i = 0; i < n; i++) {
    any |= ((const u8*)p)[i];
  }
  return any == 0;
}

/* --webrtc-stun without --webrtc: the address as the client has it, no more
 * than 200 answers a second, and no byte of the peers or the bridge, which
 * nobody set up, is touched by what else arrives. */
static void test_chatsrv_rtc_stun_only(void) {
  static u8        seed[32] = {1}, rnd[32] = {2};
  wired_srvboot_id id = {
      .cert_seed = seed,
      .random    = rnd,
      .scid      = (const u8*)"CSRSTU",
      .scid_len  = 6};
  wired_srvrun_opt opt;
  sockaddr         me;
  bytes_memset(&chatsrv_rtc_one, 0, sizeof chatsrv_rtc_one);
  bytes_memset(&csr_net, 0, sizeof csr_net);
  csr_start(0, 1);
  opt                    = csr_run;
  opt.incoming_cpu       = -1;
  opt.core_id            = -1;
  opt.no_signal_handlers = 1;
  opt.on_step            = csr_net_step;
  csr_net.fd             = wired_udp_socket();
  wired_udp_addr(&me, CSR_CLIENT, (const u8[4]){127, 0, 0, 1});
  CHECK(wired_udp_bind(csr_net.fd, &me) >= 0);
  CHECK(wired_server_run_opt(
      CSR_PORT, &id, (wired_srvrun_handler){0}, (wired_srvrun_obs){0}, &opt));
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  csr_net_read();
  wired_udp_close(csr_net.fd);
  CHECK(csr_net.got == 201 && csr_net.bad == 0);
  CHECK(chatsrv_rtc_one.stun_answered == 201);
  CHECK(chatsrv_rtc_one.stun_dropped == 100);
  CHECK(csr_zero(&chatsrv_rtc_one.rtc, sizeof chatsrv_rtc_one.rtc));
  CHECK(csr_zero(&chatsrv_rtc_one.bridge, sizeof chatsrv_rtc_one.bridge));
  CHECK(csr_zero(chatsrv_rtc_one.slots, sizeof chatsrv_rtc_one.slots));
}

/* --- log lines --- */

/* The start-up line: one whenever either is on. */
static void test_chatsrv_rtcaddr_head(void) {
  char    b[CHATSRV_RTCADDR_LINE];
  chatcfg c = {.rtc_stun = 1, .opt.port = 65535};
  chatsrv_rtcaddr_head(b, sizeof b, &c);
  CHECK(wired_cstr_eq(b, "moqt rtc: STUN only, udp port 65535"));
  c.rtc = 1;
  chatsrv_rtcaddr_head(b, sizeof b, &c);
  CHECK(wired_cstr_eq(b, "moqt rtc: POST /rtc, STUN, udp port 65535"));
  c.rtc_stun = 0;
  chatsrv_rtcaddr_head(b, sizeof b, &c);
  CHECK(wired_cstr_eq(b, "moqt rtc: POST /rtc, udp port 65535"));
}

/* Every count moves the 10 s line, each is in it, and the longest fits. */
static void test_chatsrv_rtclog(void) {
  static const char* const names[] = {
      " refused=",       " stray=",       " stun_muted=", " handshakes_bad=",
      " timeouts=",      " lapsed=",      " srtp_bad=",   " replayed=",
      " unrouted=",      " breakers=",    " opus_bad=",   " msg_bad=",
      " stun_answered=", " stun_dropped="};
  chatsrv_rtclog       l = {0};
  chatsrv_rtclog_tally t = {0};
  char                 b[CHATSRV_RTCLOG_LINE];
  u64                  at = 1;
  CHECK(sizeof t == sizeof names / sizeof names[0] * 8);
  CHECK(!chatsrv_rtclog_due(&l, at, &t));
  for (usz i = 0; i < sizeof t / 8; i++) {
    ((u64*)&t)[i] = 7;
    CHECK(!chatsrv_rtclog_due(&l, at + 9999, &t));
    CHECK(chatsrv_rtclog_due(&l, at += 10000, &t));
    CHECK(!chatsrv_rtclog_due(&l, at += 10000, &t));
  }
  bytes_memset(&t, 0xff, sizeof t);
  chatsrv_rtclog_text(b, sizeof b, &t);
  for (usz i = 0; i < sizeof names / sizeof names[0]; i++) {
    CHECK(csr_has(b, names[i]));
  }
  CHECK(csr_has(b, "moqt rtc(10s): refused=18446744073709551615 stray="));
  CHECK(csr_has(b, "stun_dropped=18446744073709551615\n"));
}

/* --- HTTP/3 --- */

static wired_http_exchange  csr_x;
static wired_h3reqdrive_req csr_rq;

static void csr_http(const char* method, wired_span path, const char* origin) {
  wired_span m = wired_span_cstr(method), o = wired_span_cstr(origin);
  wired_span b      = rtx_offer_body("", 3, 1, 1);
  csr_rq            = (wired_h3reqdrive_req){0};
  csr_rq.method     = m.p;
  csr_rq.method_len = m.n;
  csr_rq.path       = path.p;
  csr_rq.path_len   = path.n;
  csr_rq.origin     = o.p;
  csr_rq.origin_len = o.n;
  csr_rq.body       = b.p;
  csr_rq.body_len   = b.n;
  csr_out.len       = 0;
  csr_x             = (wired_http_exchange){.req = &csr_rq, .body = &csr_out};
  CHECK(chatsrv_on_http(&rtx_v, &csr_x) == 1);
}

static int csr_hinted(void) {
  return csr_x.status == 0 && csr_answer_has("connect via WebTransport");
}

static void test_chatsrv_http(void) {
  csr_start(1, 0);
  csr_http("GET", rtx_target(1), "");
  CHECK(csr_hinted());
  csr_http("POST", wired_span_cstr("/rtcx"), "");
  CHECK(csr_hinted());
  csr_http("POST", rtx_target(1), "https://a.example");
  CHECK(csr_x.status == 200 && csr_answer_has("m=audio"));
  CHECK(csr_x.field_count == 0); /* no allow-list, nothing echoed */
  rtx_v.allowed_origins = "https://a.example,https://b.example";
  csr_http("POST", rtx_target(2), "https://c.example");
  CHECK(csr_x.status == 403 && csr_out.len == 0);
  csr_http("POST", rtx_target(1), "https://b.example");
  CHECK(csr_x.status == 403 && csr_answer_has("id-taken"));
  CHECK(wired_span_eq_cstr(csr_x.fields[0].value, "https://b.example"));
  csr_start(0, 0);
  csr_http("POST", rtx_target(1), "");
  CHECK(csr_hinted());
}

void test_chatsrv_rtc(void) {
  test_chatcfg_rtc_flags();
  test_chatcfg_rtc_default_ip();
  test_chatcfg_rtc_ip6();
  test_chatcfg_rtc_errors();
  test_chatsrv_rtcio();
  test_chatsrv_rtc_off();
  test_chatsrv_rtc_off_changes_nothing();
  test_chatsrv_rtc_joins();
  test_chatsrv_rtc_ip6();
  test_chatsrv_rtc_no_df();
  test_chatsrv_rtc_again();
  test_chatsrv_rtc_again_refused();
  test_chatsrv_rtc_silent();
  test_chatsrv_rtc_stun();
  test_chatsrv_rtc_stun_only();
  test_chatsrv_rtcaddr_head();
  test_chatsrv_rtclog();
  test_chatsrv_http();
}
