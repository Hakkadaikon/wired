/* @file
 * wired_srvrun_opt.on_udp and wired_server_udp_send: the datagrams on the
 * run's port that are not QUIC's (RFC 9443 2, RFC 7983 7). Reuses
 * srvrun_test.c's sr_make_id / sr_build_client_initial / sr_start_once.
 *
 * Test list:
 * - every first byte: the hook gets exactly those with the QUIC Bit clear.
 * - no hook: no first byte is taken from QUIC.
 * - an empty datagram, or one from another listener: left to QUIC.
 * - the hook sees the loop's clock, the sender and the datagram's own bytes.
 * - a taken datagram claims no connection; a QUIC Initial beside the hook
 *   still opens one, which then offers no grease_quic_bit.
 * - grease_quic_bit: no_grease_quic_bit omits it and nothing else changes;
 *   on_udp sets that in the run's own id, never in the caller's.
 * - a real run: a STUN-shaped datagram over IPv4 and IPv6 reaches the hook
 *   and is answered from the run's port, from the hook and from on_step, with
 *   no ECN mark.
 * - send refused: empty, no run serving, AF_XDP with an unknown neighbour. */

#include "app/http3/server/srvrun/srvrun.h"
#include "common/bytes/util/be.h"
#include "test.h"
#include "tls/ext/grease/grease.h"
#include "tls/ext/stp/server_tp.h"

#define SRVUDPT_PORT 47655

static struct {
  int             calls;
  int             answer; /* reply from the hook itself */
  u64             now;
  const sockaddr* from;
  sockaddr        peer;
  u8*             p;
  usz             n;
} g_srvudpt;

static void srvudpt_hook(
    void* ctx, u64 now_ms, const sockaddr* from, wired_mspan dg) {
  CHECK(ctx == &g_srvudpt);
  g_srvudpt.calls++;
  g_srvudpt.now  = now_ms;
  g_srvudpt.from = from;
  g_srvudpt.peer = *from;
  g_srvudpt.p    = dg.p;
  g_srvudpt.n    = dg.n;
  if (g_srvudpt.answer) {
    CHECK(wired_server_udp_send(from, wired_span_of(dg.p, dg.n)) == 1);
  }
}

static void srvudpt_reset(srvrun_cfg* cfg, wired_srvrun_on_udp hook) {
  wired_srvrun_opt opt = {.on_udp = hook, .on_udp_ctx = &g_srvudpt};
  bytes_memset(&g_srvudpt, 0, sizeof g_srvudpt);
  srvrun_udp_take(cfg, &opt);
}

static void srvudpt_off(void) {
  g_srvrun_env.on_udp = 0;
  g_srvrun_env.udp_fd = 0;
}

/* RFC 9443 2, Figure 2: [64..127] and [192..255] are QUIC's. */
static void test_srvudp_takes_every_first_byte_without_the_quic_bit(void) {
  wired_srvboot_id id  = {.scid_len = 8};
  srvrun_cfg       cfg = {.fd = -1, .id = &id, .env = &g_srvrun_env};
  sockaddr         peer;
  srvrun_step_ctx  ctx = {&cfg, &peer, 0, 77, 0};
  int              ok  = 1;
  wired_udp_addr(&peer, 9, (const u8[4]){192, 0, 2, 1});
  srvudpt_reset(&cfg, srvudpt_hook);
  for (int b = 0; b < 256; b++) {
    u8  dg[2] = {(u8)b, 1};
    int quic  = (b >= 64 && b <= 127) || b >= 192;
    ok &= srvrun_udp_taken(&ctx, wired_mspan_of(dg, 2)) == !quic;
  }
  CHECK(ok);
  CHECK(g_srvudpt.calls == 128);
  srvudpt_off();
}

static void test_srvudp_without_a_hook_quic_keeps_every_byte(void) {
  wired_srvboot_id id    = {.scid_len = 8};
  srvrun_cfg       cfg   = {.fd = -1, .id = &id, .env = &g_srvrun_env};
  srvrun_step_ctx  ctx   = {&cfg, 0, 0, 0, 0};
  int              taken = 0;
  srvudpt_reset(&cfg, 0);
  for (int b = 0; b < 256; b++) {
    u8 dg[1] = {(u8)b};
    taken |= srvrun_udp_taken(&ctx, wired_mspan_of(dg, 1));
  }
  CHECK(taken == 0);
  CHECK(id.no_grease_quic_bit == 0);
  srvudpt_off();
}

static void test_srvudp_leaves_empty_and_other_listeners_alone(void) {
  wired_srvboot_id id    = {.scid_len = 8};
  srvrun_cfg       cfg   = {.fd = 5, .id = &id, .env = &g_srvrun_env};
  srvrun_step_ctx  ctx   = {&cfg, 0, 0, 0, 0};
  u8               dg[1] = {0};
  sockaddr         peer  = {0};
  ctx.peer               = &peer;
  srvudpt_reset(&cfg, srvudpt_hook);
  CHECK(srvrun_udp_taken(&ctx, wired_mspan_of(dg, 0)) == 0);
  g_srvrun_env.rx_fd = 6; /* the aux or preferred-address socket */
  CHECK(srvrun_udp_taken(&ctx, wired_mspan_of(dg, 1)) == 0);
  g_srvrun_env.rx_fd = 5;
  CHECK(srvrun_udp_taken(&ctx, wired_mspan_of(dg, 1)) == 1);
  g_srvrun_env.rx_fd = 0;
  CHECK(g_srvudpt.calls == 1);
  srvudpt_off();
}

/* A taken datagram never reaches QUIC (no slot, no reply); a real client
 * Initial beside the hook still opens its connection, whose transport
 * parameters are built without grease_quic_bit (RFC 9443 3). */
static void test_srvudp_serve_splits_hook_and_quic(void) {
  wired_srvboot_id id;
  u8               seed[32], rnd[32], dg[1500], stun[20] = {0, 1};
  conntable        table[WIRED_CONNTABLE_CAP];
  sockaddr         peer = {0};
  srvrun_state     st   = {table, g_srvrun_state.conns};
  srvrun_cfg       cfg  = {.fd = -1, .id = &id, .env = &g_srvrun_env};
  srvrun_step_ctx  ctx  = {&cfg, &peer, &st, 1234, 0};
  usz total             = sr_build_client_initial(dg, sizeof dg, g_sr_odcid, 8);
  sr_make_id(&id, seed, rnd);
  srvudpt_reset(&cfg, srvudpt_hook);
  conntable_init(table, WIRED_CONNTABLE_CAP);
  st.conns[0] = (srvrun_conn){0};
  srvrun_test_reset_send_count();
  srvrun_serve(&ctx, wired_mspan_of(stun, sizeof stun));
  CHECK(g_srvudpt.calls == 1 && g_srvudpt.now == 1234);
  CHECK(g_srvudpt.from == &peer);
  CHECK(g_srvudpt.p == stun && g_srvudpt.n == sizeof stun);
  CHECK(st.conns[0].up == 0 && srvrun_test_send_count() == 0);
  srvrun_serve(&ctx, wired_mspan_of(dg, total));
  CHECK(g_srvudpt.calls == 1);
  CHECK(st.conns[0].up == 1);
  CHECK(st.conns[0].s.sdrv.limits.no_grease_quic_bit == 1);
  srvudpt_off();
}

/* RFC 9287 3: the parameter is the last one: id 0x2ab2 as a two-byte varint
 * (RFC 9000 16: 0x40 | 0x2a, 0xb2), then a zero length. */
static void test_srvudp_tp_drops_only_grease_quic_bit(void) {
  static const u8 cid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  static const u8 gr[3]  = {0x6a, 0xb2, 0x00};
  u8              a[256], b[256];
  wired_obuf      oa = obuf_of(a, sizeof a), ob = obuf_of(b, sizeof b);
  stp_limits      on = {0}, off = {.no_grease_quic_bit = 1};
  wired_span      c = wired_span_of(cid, 8), none = {0, 0};
  CHECK(stp_build_server_ret(c, c, none, none, &on, &oa));
  CHECK(stp_build_server_ret(c, c, none, none, &off, &ob));
  CHECK(oa.len == ob.len + sizeof gr);
  CHECK(ct_diffn(a, b, ob.len) == 0);
  CHECK(ct_diffn(a + ob.len, gr, sizeof gr) == 0);
  CHECK(stp_build_server_ret(c, c, none, none, 0, &ob));
  CHECK(ob.len == oa.len);
}

/* serve_env start to finish: the hook switches the parameter off in the
 * run's own id only, and the send side closes with the run. */
static void test_srvudp_run_owns_the_grease_switch(void) {
  wired_srvboot_id id;
  u8               seed[32], rnd[32], dg[1] = {0};
  sockaddr         to;
  wired_srvrun_opt opt = {.incoming_cpu = -1, .no_signal_handlers = 1};
  wired_udp_addr(&to, 9, (const u8[4]){127, 0, 0, 1});
  sr_make_id(&id, seed, rnd);
  CHECK(sr_start_once(&id, &opt) == 1);
  CHECK(wired_server_run_id()->no_grease_quic_bit == 0);
  opt.on_udp = srvudpt_hook;
  CHECK(sr_start_once(&id, &opt) == 1);
  CHECK(wired_server_run_id()->no_grease_quic_bit == 1);
  CHECK(id.no_grease_quic_bit == 0);
  CHECK(wired_server_udp_send(&to, wired_span_of(dg, 1)) == 0);
  srvudpt_off();
}

/* One real run: on_step plays the client (its sockets talk to the run's
 * port over loopback) and ends the run. */
static struct {
  i64      cfd;
  sockaddr srv;
  int      step;
  u8       got[2][32];
  usz      got_n[2];
  u8       ecn[2];
  u16      from_be[2];
} g_srvudpe;

static void srvudpe_read(int i) {
  mmsg_buf b = {.buf = wired_mspan_of(g_srvudpe.got[i], 32)};
  CHECK(poll_wait_readable(g_srvudpe.cfd, 1000) > 0);
  CHECK(wired_udp_recvmmsg_nowait(g_srvudpe.cfd, &b, 1) == 1);
  g_srvudpe.got_n[i]   = b.len;
  g_srvudpe.ecn[i]     = b.ecn;
  g_srvudpe.from_be[i] = b.src.port_be;
}

static void srvudpe_step(void* ctx, u64 now_ms) {
  static const u8 dg[4] = {0x00, 0x01, 0x21, 0x12};
  (void)ctx, (void)now_ms;
  g_srvudpe.step++;
  if (g_srvudpe.step == 1) {
    CHECK(wired_udp_send(g_srvudpe.cfd, &g_srvudpe.srv, wired_span_of(dg, 4)));
  }
  if (g_srvudpt.calls && !g_srvudpe.got_n[0]) {
    srvudpe_read(0);
    CHECK(wired_server_udp_send(&g_srvudpt.peer, wired_span_of(dg, 3)) == 1);
    CHECK(wired_server_udp_send(&g_srvudpt.peer, wired_span_of(dg, 0)) == 0);
    srvudpe_read(1);
  }
  if (g_srvudpe.got_n[1] || g_srvudpe.step > 400) {
    __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  }
}

static void srvudpe_run(const sockaddr* srv) {
  wired_srvboot_id id;
  u8               seed[32], rnd[32];
  wired_srvrun_opt opt = {
      .incoming_cpu       = -1,
      .core_id            = -1,
      .no_signal_handlers = 1,
      .on_step            = srvudpe_step,
      .on_udp             = srvudpt_hook,
      .on_udp_ctx         = &g_srvudpt};
  bytes_memset(&g_srvudpt, 0, sizeof g_srvudpt);
  bytes_memset(&g_srvudpe, 0, sizeof g_srvudpe);
  g_srvudpt.answer = 1;
  g_srvudpe.srv    = *srv;
  g_srvudpe.cfd    = wired_udp_socket();
  wired_udp_recvtos_enable(g_srvudpe.cfd);
  sr_make_id(&id, seed, rnd);
  CHECK(wired_server_run_opt(
      SRVUDPT_PORT, &id, (wired_srvrun_handler){0}, (wired_srvrun_obs){0},
      &opt));
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  wired_udp_close(g_srvudpe.cfd);
  CHECK(g_srvudpt.calls == 1);
  CHECK(g_srvudpe.got_n[0] == 4 && g_srvudpe.got_n[1] == 3);
  CHECK(g_srvudpe.ecn[0] == 0 && g_srvudpe.ecn[1] == 0);
  CHECK(g_srvudpe.from_be[0] == srv->port_be);
  CHECK(g_srvudpe.from_be[1] == srv->port_be);
  srvudpt_off();
}

static void test_srvudp_answers_over_ipv4(void) {
  sockaddr srv;
  wired_udp_addr(&srv, SRVUDPT_PORT, (const u8[4]){127, 0, 0, 1});
  srvudpe_run(&srv);
  /* a dual-stack socket reports an IPv4 sender as ::ffff:a.b.c.d */
  CHECK(wired_udp_addr4_be(&g_srvudpt.peer) == 0x7f000001);
  CHECK(g_srvudpt.peer.addr[10] == 0xff && g_srvudpt.peer.addr[11] == 0xff);
}

/* ::1, skipped where the host has no IPv6 loopback. */
static void test_srvudp_answers_over_ipv6(void) {
  sockaddr srv = {.family = WIRED_AF_INET6, .addr = {[15] = 1}};
  i64      fd  = wired_udp_socket();
  i64      r   = wired_udp_bind(fd, &srv);
  wired_udp_close(fd);
  if (r < 0) {
    printf("skip: no IPv6 loopback\n");
    return;
  }
  wired_udp_addr(&srv, SRVUDPT_PORT, (const u8[4]){0, 0, 0, 0});
  srv.addr[15] = 1;
  srvudpe_run(&srv);
  CHECK(g_srvudpt.peer.addr[15] == 1 && g_srvudpt.peer.addr[10] == 0);
}

/* wired_srvxdp_send only reaches an address whose MAC it has learned. */
static void test_srvudp_xdp_refuses_an_unknown_neighbour(void) {
  static wired_srvxdp x;
  u8                  dg[1] = {0};
  sockaddr            to;
  wired_udp_addr(&to, 9, (const u8[4]){192, 0, 2, 1});
  g_srvrun_env.udp_fd  = 3;
  g_srvrun_env.udp_xdp = &x;
  CHECK(wired_server_udp_send(&to, wired_span_of(dg, 1)) == 0);
  g_srvrun_env.udp_xdp = 0;
  srvudpt_off();
}

void test_srvrun_udp(void) {
  test_srvudp_takes_every_first_byte_without_the_quic_bit();
  test_srvudp_without_a_hook_quic_keeps_every_byte();
  test_srvudp_leaves_empty_and_other_listeners_alone();
  test_srvudp_serve_splits_hook_and_quic();
  test_srvudp_tp_drops_only_grease_quic_bit();
  test_srvudp_run_owns_the_grease_switch();
  test_srvudp_answers_over_ipv4();
  test_srvudp_answers_over_ipv6();
  test_srvudp_xdp_refuses_an_unknown_neighbour();
}
