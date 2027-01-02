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
 *   no ECN mark; DSCP 46 arrives as 0xb8 and does not stay for the next
 *   one. A run carries the DSCP in each of its datagrams.
 * - sending in a turn: nothing leaves before the flush; then every datagram
 *   arrives whole, in order and with its own DSCP, whatever of size, peer
 *   and DSCP changes in between, past the store's count and octets, and
 *   larger than the store. Outside of a turn each leaves at once.
 * - nothing queued stays behind while the loop waits for input.
 * - a kernel that cannot do UDP_SEGMENT is asked once per run, by both
 *   senders; an error of one size or moment changes nothing.
 * - the kernel's drops at the socket are read, and logged once per interval.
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
    CHECK(wired_server_udp_send(from, 0, wired_span_of(dg.p, dg.n)) == 1);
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
  CHECK(wired_server_udp_send(&to, 0, wired_span_of(dg, 1)) == 0);
  srvudpt_off();
}

/* One real run: on_step plays the client (its sockets talk to the run's
 * port over loopback) and ends the run. */
static struct {
  i64      cfd;
  sockaddr srv;
  int      step;
  u8       got[3][32];
  usz      got_n[3];
  int      tos[3]; /* the whole octet: DSCP and ECN */
  u16      from_be[3];
} g_srvudpe;

/* One datagram into buf: its TOS (IPv4) or traffic class (IPv6) octet, -1
 * when the kernel names none. Both are an int after the cmsg header
 * (ip(7) IP_RECVTOS, ipv6(7) IPV6_RECVTCLASS). */
static int srvudpt_read_tos(i64 fd, wired_mspan buf, usz* n, sockaddr* from) {
  u8      c[WIRED_RECV_CMSG_CAP] = {0};
  iovec   v                      = {buf.p, buf.n};
  mmsghdr m                      = {0};
  m.msg_hdr.msg_name             = from;
  m.msg_hdr.msg_namelen          = sizeof *from;
  m.msg_hdr.msg_iov              = &v;
  m.msg_hdr.msg_iovlen           = 1;
  m.msg_hdr.msg_control          = c;
  m.msg_hdr.msg_controllen       = sizeof c;
  CHECK(wired_arch_recvmmsg(fd, &m, 1, WIRED_MSG_DONTWAIT, 0) == 1);
  *n = m.msg_len;
  return m.msg_hdr.msg_controllen > WIRED_CMSG_HDR_LEN ? c[WIRED_CMSG_HDR_LEN]
                                                       : -1;
}

static void srvudpe_read(int i) {
  sockaddr from;
  CHECK(poll_wait_readable(g_srvudpe.cfd, 1000) > 0);
  g_srvudpe.tos[i] = srvudpt_read_tos(
      g_srvudpe.cfd, wired_mspan_of(g_srvudpe.got[i], 32), &g_srvudpe.got_n[i],
      &from);
  g_srvudpe.from_be[i] = from.port_be;
}

static void srvudpe_step(void* ctx, u64 now_ms) {
  static const u8 dg[4] = {0x00, 0x01, 0x21, 0x12};
  (void)ctx, (void)now_ms;
  g_srvudpe.step++;
  if (g_srvudpe.step == 1) {
    CHECK(wired_udp_send(g_srvudpe.cfd, &g_srvudpe.srv, wired_span_of(dg, 4)));
  }
  if (g_srvudpe.got_n[0] && !g_srvudpe.got_n[1]) {
    srvudpe_read(1);
    srvudpe_read(2);
  }
  if (g_srvudpt.calls && !g_srvudpe.got_n[0]) { /* it leaves after this */
    srvudpe_read(0);
    CHECK(
        wired_server_udp_send(&g_srvudpt.peer, 46, wired_span_of(dg, 3)) == 1);
    CHECK(wired_server_udp_send(&g_srvudpt.peer, 0, wired_span_of(dg, 3)) == 1);
    CHECK(wired_server_udp_send(&g_srvudpt.peer, 0, wired_span_of(dg, 0)) == 0);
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
  CHECK(g_srvudpe.got_n[2] == 3);
  /* RFC 8837 5: 46 is EF; RFC 3168 5: the DSCP is above the two ECN bits,
   * which stay 0. The mark is the one datagram's, not the socket's. */
  CHECK(g_srvudpe.tos[0] == 0);
  CHECK(g_srvudpe.tos[1] == 0xb8);
  CHECK(g_srvudpe.tos[2] == 0);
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
  CHECK(wired_server_udp_send(&to, 0, wired_span_of(dg, 1)) == 0);
  g_srvrun_env.udp_xdp = 0;
  srvudpt_off();
}

/* ---- runs of datagrams in one sendmsg ---- */

static struct {
  i64      fd[2]; /* two receivers */
  sockaddr at[2];
  u8       b[40][1500];
  usz      n[40]; /* octets of each */
} g_srvudpq;

static void srvudpq_open(void) {
  for (u16 i = 0; i < 2; i++) {
    g_srvudpq.fd[i] = wired_udp_socket();
    wired_udp_addr(
        &g_srvudpq.at[i], SRVUDPT_PORT + 1 + i, (const u8[4]){127, 0, 0, 1});
    CHECK(wired_udp_bind(g_srvudpq.fd[i], &g_srvudpq.at[i]) == 0);
    wired_udp_recvtos_enable(g_srvudpq.fd[i]);
  }
  g_srvrun_env.udp_fd      = wired_udp_socket();
  g_srvrun_env.step_now_on = 1;
  g_srvrun_env.udpq.n = g_srvrun_env.udpq.len = 0;
}

static void srvudpq_close(void) {
  wired_udp_close(g_srvudpq.fd[0]);
  wired_udp_close(g_srvudpq.fd[1]);
  wired_udp_close(g_srvrun_env.udp_fd);
  g_srvrun_env.step_now_on = 0;
  srvudpt_off();
}

/* n octets of value v to receiver i. */
static void srvudpq_send(int i, u8 dscp, u8 v, usz n) {
  u8 dg[1500];
  bytes_memset(dg, v, n);
  CHECK(
      wired_server_udp_send(&g_srvudpq.at[i], dscp, wired_span_of(dg, n)) == 1);
}

/* What receiver i has: how many. */
static usz srvudpq_read(int i) {
  mmsg_buf m[40] = {0};
  i64      r;
  for (usz k = 0; k < 40; k++) {
    m[k].buf = wired_mspan_of(g_srvudpq.b[k], sizeof g_srvudpq.b[k]);
  }
  r = wired_udp_recvmmsg_nowait(g_srvudpq.fd[i], m, 40);
  for (i64 k = 0; k < r; k++) {
    g_srvudpq.n[k] = m[k].len;
    CHECK(m[k].ecn == 0);
  }
  return r < 0 ? 0 : (usz)r;
}

/* The k-th one is n octets of value v. */
static int srvudpq_is(usz k, u8 v, usz n) {
  int ok = g_srvudpq.n[k] == n;
  for (usz i = 0; i < n; i++) {
    ok &= g_srvudpq.b[k][i] == v;
  }
  return ok;
}

static void test_srvudpq_run(void) {
  srvudpq_open();
  for (u8 v = 0; v < 5; v++) {
    srvudpq_send(0, 34, v, 500);
  }
  CHECK(srvudpq_read(0) == 0 && g_srvrun_env.udpq.n == 5);
  srvudpq_send(0, 34, 5, 120); /* the frame's end closes the run */
  CHECK(g_srvrun_env.udpq.n == 0);
  CHECK(srvudpq_read(0) == 6 && srvudpq_is(5, 5, 120));
  for (u8 v = 0; v < 5; v++) {
    CHECK(srvudpq_is(v, v, 500));
  }
  srvudpq_send(0, 0, 9, 1);
  CHECK(srvudpq_read(0) == 0);
  srvrun_udpq_flush(&g_srvrun_env);
  srvrun_udpq_flush(&g_srvrun_env); /* nothing twice */
  CHECK(srvudpq_read(0) == 1 && srvudpq_is(0, 9, 1));
  srvudpq_close();
}

static void test_srvudpq_run_dscp(void) {
  u8       b[1500];
  usz      n;
  sockaddr from;
  srvudpq_open();
  srvudpq_send(0, 46, 1, 400);
  srvudpq_send(0, 46, 2, 400);
  srvudpq_send(0, 0, 3, 400);
  srvrun_udpq_flush(&g_srvrun_env);
  for (int i = 0; i < 3; i++) {
    int tos = srvudpt_read_tos(
        g_srvudpq.fd[0], wired_mspan_of(b, sizeof b), &n, &from);
    CHECK(tos == (i < 2 ? 0xb8 : 0) && n == 400 && b[0] == i + 1);
  }
  srvudpq_close();
}

static void test_srvudpq_changes(void) {
  srvudpq_open();
  srvudpq_send(0, 34, 1, 100);
  srvudpq_send(0, 34, 2, 101); /* larger than the run's */
  CHECK(g_srvrun_env.udpq.n == 1);
  srvudpq_send(0, 46, 3, 101); /* another DSCP */
  CHECK(g_srvrun_env.udpq.n == 1);
  srvudpq_send(1, 46, 4, 101); /* another peer */
  CHECK(g_srvrun_env.udpq.n == 1);
  CHECK(srvudpq_read(1) == 0);
  srvrun_udpq_flush(&g_srvrun_env);
  CHECK(srvudpq_read(1) == 1 && srvudpq_is(0, 4, 101));
  CHECK(srvudpq_read(0) == 3);
  CHECK(srvudpq_is(0, 1, 100) && srvudpq_is(1, 2, 101));
  CHECK(srvudpq_is(2, 3, 101));
  srvudpq_close();
}

/* One more than fits, by count and by octets. */
static void test_srvudpq_full(void) {
  srvudpq_open();
  for (u8 v = 0; v <= SRVRUN_UDPQ_SEGS; v++) {
    srvudpq_send(0, 0, v, 10);
  }
  CHECK(g_srvrun_env.udpq.n == 1);
  CHECK(srvudpq_read(0) == SRVRUN_UDPQ_SEGS);
  CHECK(srvudpq_is(SRVRUN_UDPQ_SEGS - 1, SRVRUN_UDPQ_SEGS - 1, 10));
  srvrun_udpq_flush(&g_srvrun_env);
  CHECK(srvudpq_read(0) == 1 && srvudpq_is(0, SRVRUN_UDPQ_SEGS, 10));
  for (u8 v = 0; v <= SRVRUN_UDPQ_CAP / 1200; v++) {
    srvudpq_send(0, 0, v, 1200);
  }
  CHECK(g_srvrun_env.udpq.n == 1);
  CHECK(srvudpq_read(0) == SRVRUN_UDPQ_CAP / 1200);
  srvudpq_close();
}

/* A kernel that refuses a run as a whole (udp(7): UDP_SEGMENT needs
 * checksums, which SO_NO_CHECK turns off) gets the datagrams one by one. */
static void test_srvudpq_refused(void) {
  int on = 1;
  srvudpq_open();
  CHECK(
      wired_arch_setsockopt(
          g_srvrun_env.udp_fd, WIRED_SOL_SOCKET, 11 /* SO_NO_CHECK */, &on,
          sizeof on) == 0);
  srvudpq_send(0, 34, 1, 700);
  srvudpq_send(0, 34, 2, 700);
  CHECK(
      wired_udp_send_gso_tos(
          g_srvrun_env.udp_fd, &g_srvudpq.at[0],
          wired_span_of(g_srvrun_env.udpq.buf, 1400), 700, 0) < 0);
  srvudpq_send(0, 34, 3, 30);
  CHECK(srvudpq_read(0) == 3 && srvudpq_is(0, 1, 700));
  CHECK(srvudpq_is(1, 2, 700) && srvudpq_is(2, 3, 30));
  srvudpq_close();
}

static void test_srvudpq_at_once(void) {
  static u8 big[SRVRUN_UDPQ_CAP + 1];
  srvudpq_open();
  srvudpq_send(0, 0, 1, 10);
  CHECK(
      wired_server_udp_send(
          &g_srvudpq.at[0], 0, wired_span_of(big, sizeof big)) == 1);
  CHECK(srvudpq_read(0) == 2 && srvudpq_is(0, 1, 10)); /* still in order */
  g_srvrun_env.step_now_on = 0;
  srvudpq_send(0, 0, 2, 10);
  CHECK(g_srvrun_env.udpq.n == 0);
  CHECK(srvudpq_read(0) == 1 && srvudpq_is(0, 2, 10));
  srvudpq_close();
}

/* ---- drops ---- */

/* More than the smallest receive buffer holds: what does not arrive is what
 * the kernel counts. */
static void test_srvudp_rxdrop(void) {
  srvrun_cfg cfg = {.env = &g_srvrun_env};
  u32        lost;
  usz        got = 0, n;
  int        min = 1;
  srvudpq_open();
  cfg.fd = g_srvudpq.fd[0];
  wired_arch_setsockopt(
      cfg.fd, WIRED_SOL_SOCKET, WIRED_SO_RCVBUF, &min, sizeof min);
  CHECK(wired_udp_drops(cfg.fd, &lost) == 0 && lost == 0);
  for (u8 v = 0; v < 30; v++) {
    srvudpq_send(0, 0, v, 1200);
  }
  srvrun_udpq_flush(&g_srvrun_env);
  while ((n = srvudpq_read(0)) != 0) {
    got += n;
  }
  CHECK(wired_udp_drops(cfg.fd, &lost) == 0 && lost > 0 && lost + got == 30);
  g_srvrun_env.rxdrop_n  = 0;
  g_srvrun_env.rxdrop_ms = 5000;
  srvrun_rxdrop_poll(&cfg, 5000 + SRVRUN_RXDROP_MS - 1);
  CHECK(g_srvrun_env.rxdrop_n == 0);
  srvrun_rxdrop_poll(&cfg, 5000 + SRVRUN_RXDROP_MS);
  CHECK(g_srvrun_env.rxdrop_n == lost);
  CHECK(wired_udp_drops(-1, &lost) < 0);
  g_srvrun_env.rxdrop_n = 0;
  srvudpq_close();
}

/* ---- a kernel without UDP_SEGMENT ---- */

/* udp(7), net/ipv4/udp.c: EIO is a route without checksum offload. EINVAL
 * and EMSGSIZE also come for one size, the others pass. */
static void test_srvrun_gso_errors(void) {
  static const struct {
    i64 r;
    int off;
  } t[] = {{100, 0}, {0, 0},   {-5, 1}, {-95, 1},  {-90, 0}, {-22, 0},
           {-11, 0}, {-12, 0}, {-1, 0}, {-105, 0}, {-101, 0}};
  for (usz i = 0; i < sizeof t / sizeof *t; i++) {
    g_srvrun_env.gso_off = 0;
    srvrun_gso_note(&g_srvrun_env, t[i].r);
    CHECK(g_srvrun_env.gso_off == t[i].off);
  }
  g_srvrun_env.gso_off = 1;
  srvrun_gso_note(&g_srvrun_env, 100);
  CHECK(g_srvrun_env.gso_off == 1); /* for the run's whole life */
  g_srvrun_env.gso_off = 0;
}

/* The kernel's own refusal is kept, whichever way the run is sent: a UNIX
 * stream socket takes no destination, unix(7): EOPNOTSUPP. */
static void test_srvrun_gso_send_notes(void) {
  static u8  two[1400];
  wired_span all = wired_span_of(two, sizeof two);
  i64        fd  = wired_arch_socket(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
  sockaddr   to;
  CHECK(fd >= 0);
  wired_udp_addr(&to, SRVUDPT_PORT, (const u8[4]){127, 0, 0, 1});
  for (int tos = -1; tos < 1; tos++) {
    g_srvrun_env.gso_off = 0;
    CHECK(srvrun_gso_send(&g_srvrun_env, fd, &to, all, 700, tos) == -95);
    CHECK(g_srvrun_env.gso_off == 1);
  }
  g_srvrun_env.gso_off = 0;
  wired_arch_close(fd);
}

/* Once off, no run is offered to the kernel: nothing of it arrives, and what
 * both senders put out instead arrives one by one. */
static void test_srvrun_gso_off(void) {
  srvrun_cfg cfg = {.env = &g_srvrun_env};
  static u8  two[1400];
  wired_span all = wired_span_of(two, sizeof two);
  srvudpq_open();
  cfg.fd = g_srvrun_env.udp_fd;
  for (int tos = -1; tos < 1; tos++) {
    i64 r =
        srvrun_gso_send(&g_srvrun_env, cfg.fd, &g_srvudpq.at[0], all, 700, tos);
    CHECK(r == 1400 && srvudpq_read(0) == 2);
  }
  g_srvrun_env.gso_off = 1;
  CHECK(
      srvrun_gso_send(&g_srvrun_env, cfg.fd, &g_srvudpq.at[0], all, 700, -1) <
      0);
  CHECK(
      srvrun_gso_send(&g_srvrun_env, cfg.fd, &g_srvudpq.at[0], all, 700, 0) <
      0);
  CHECK(srvudpq_read(0) == 0);
  srvudpq_send(0, 34, 7, 700);
  srvudpq_send(0, 34, 8, 700);
  srvrun_udpq_flush(&g_srvrun_env);
  CHECK(srvudpq_read(0) == 2 && srvudpq_is(0, 7, 700) && srvudpq_is(1, 8, 700));
  g_srvrun_env.gso_fd       = 0;
  g_srvrun_env.gso_unmarked = 1;
  g_srvrun_env.gso_peer     = g_srvudpq.at[0];
  g_srvrun_env.gso_seg_size = 700;
  g_srvrun_env.gso_len      = 1400;
  g_srvrun_env.gso_count    = 2;
  srvrun_stage_flush(&cfg);
  CHECK(srvudpq_read(0) == 2);
  g_srvrun_env.gso_unmarked = 0;
  srvudpq_close();
  srvudpt_reset(&cfg, 0); /* a new run tries again */
  CHECK(g_srvrun_env.gso_off == 0);
  srvudpt_off();
}

/* ---- before the wait ---- */

/* What a timer's hook queued leaves before the loop waits for input: here it
 * is the input. The socket's own timeout ends a wait that gets none. */
static void test_srvudpq_leaves_before_the_wait(void) {
  static conntable table[WIRED_CONNTABLE_CAP];
  static u8        room[4][1500];
  wired_srvboot_id id    = {.scid_len = 8};
  srvrun_cfg       cfg   = {.id = &id, .env = &g_srvrun_env};
  srvrun_state     st    = {table, sr_test_conns()};
  i64              ms[2] = {0, 300000}; /* struct timeval */
  mmsg_buf         b[4]  = {0};
  for (usz i = 0; i < 4; i++) {
    b[i].buf = wired_mspan_of(room[i], sizeof room[i]);
  }
  conntable_init(table, WIRED_CONNTABLE_CAP);
  srvudpq_open();
  wired_udp_close(g_srvrun_env.udp_fd);
  cfg.fd = g_srvudpq.fd[0];
  srvudpt_reset(&cfg, srvudpt_hook);
  CHECK(
      wired_arch_setsockopt(
          cfg.fd, WIRED_SOL_SOCKET, 20 /* SO_RCVTIMEO */, ms, sizeof ms) == 0);
  g_srvrun_env.step_now_on = 1;
  srvudpq_send(0, 0, 1, 9);
  CHECK(g_srvrun_env.udpq.n == 1 && srvrun_recv_blocks_unbounded(&cfg, &st));
  srvrun_step(&cfg, &st, b, 4);
  CHECK(g_srvudpt.calls == 1 && g_srvudpt.n == 9);
  g_srvrun_env.udp_fd = wired_udp_socket();
  srvudpq_close();
}

void test_srvrun_udp(void) {
  test_srvrun_gso_errors();
  test_srvrun_gso_send_notes();
  test_srvrun_gso_off();
  test_srvudpq_leaves_before_the_wait();
  test_srvudpq_run();
  test_srvudpq_run_dscp();
  test_srvudpq_changes();
  test_srvudpq_full();
  test_srvudpq_refused();
  test_srvudpq_at_once();
  test_srvudp_rxdrop();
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
