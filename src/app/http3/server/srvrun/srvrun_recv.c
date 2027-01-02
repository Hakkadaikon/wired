#include "app/http3/server/srvrun/srvrun_impl.h"

static void srvrun_recv_serve_one(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs, i64 fd);
static void srvrun_recv_serve_single(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs);
static void srvrun_recv_serve(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs);
static void srvrun_app_step(const srvrun_cfg* cfg);
static void srvrun_step_clock(const srvrun_cfg* cfg);
static i64  srvrun_recv_fresh(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs);
static void srvrun_rx_init(wired_srvrun_env* env, mmsg_buf* bufs);

/* AF_XDP rx_burst step: pause once on an empty burst, same spin-step shape
 * as wired_srvpoll_spin_step (srvrun_recv below). */
static i64 srvrun_recv_xdp(const srvrun_cfg* cfg, mmsg_buf* bufs, usz nbufs) {
  i64 n = wired_srvxdp_rx_burst(cfg->xdp, bufs, nbufs);
  if (!n) {
    wired_arch_pause();
  }
  return n;
}

/* The batch receive call itself: AF_XDP when cfg->xdp is set, MSG_DONTWAIT
 * spin-step in busy_poll mode, the existing blocking recvmmsg otherwise
 * (byte-identical default path). */
i64 srvrun_recv(const srvrun_cfg* cfg, mmsg_buf* bufs, usz nbufs) {
  if (cfg->xdp) {
    return srvrun_recv_xdp(cfg, bufs, nbufs);
  }
  if (cfg->busy_poll) {
    return wired_srvpoll_spin_step(cfg->fd, bufs, nbufs);
  }
  return wired_udp_recvmmsg(cfg->fd, bufs, nbufs);
}

/* RFC 9000 9.6.2 two-socket receive: with a preferred-address (or aux)
 * socket bound, the wait covers every fd, so neither may block the other --
 * drain each with a non-blocking batch, marking env->rx_fd so slot claims,
 * stateless replies and rebind detection know which path a datagram arrived on.
 */
static void srvrun_recv_serve_one(
    const srvrun_cfg* cfg,
    srvrun_state*     st,
    mmsg_buf*         bufs,
    usz               nbufs,
    i64               fd) {
  i64 r           = wired_udp_recvmmsg_nowait(fd, bufs, nbufs);
  cfg->env->rx_fd = fd;
  if (r > 0) {
    srvrun_serve_batch(cfg, st, bufs, r);
  }
  cfg->env->rx_fd = 0;
}

/* srvrun_recv, then a fresh step clock when that receive slept without a
 * bound (srvrun_recv_blocks_unbounded): a boot claimed from it must not be
 * stamped with the pre-wait time, or it is reaped as overdue (RFC 9000
 * 21.6) right after its flight. Any other receive returns at once, so the
 * step's own reading stands and no clock syscall is added. */
static i64 srvrun_recv_fresh(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs) {
  int slept = srvrun_recv_blocks_unbounded(cfg, st);
  i64 r     = srvrun_recv(cfg, bufs, nbufs);
  if (slept) {
    srvrun_step_clock(cfg);
  }
  return r;
}

static void srvrun_recv_serve_single(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs) {
  i64 r = srvrun_recv_fresh(cfg, st, bufs, nbufs);
  if (r > 0) {
    srvrun_serve_batch(cfg, st, bufs, r);
  }
}

/* One socket: its own (possibly blocking) receive. Several (the
 * preferred-address and/or aux listener, or a TCP side beside it): each
 * drained non-blocking. */
static void srvrun_recv_serve(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs) {
  i64 fds[POLL_WAIT_MAX];
  usz n = srvrun_listen_fds(cfg, fds);
  if (srvrun_single_socket(cfg)) {
    srvrun_recv_serve_single(cfg, st, bufs, nbufs);
    return;
  }
  for (usz i = 0; i < n; i++) {
    srvrun_recv_serve_one(cfg, st, bufs, nbufs, fds[i]);
  }
}

/* wired_srvrun_opt.on_step: the app's own per-step work (e.g. a clock-
 * paced publisher), given the same monotonic clock the loop's timers use. */
static void srvrun_app_step(const srvrun_cfg* cfg) {
  if (cfg->on_step) {
    cfg->on_step(cfg->on_step_ctx, srvrun_now_ms(cfg));
  }
}

/* The TCP side's accepts, connections and timers, every step. */
void srvrun_qx_step(const srvrun_cfg* cfg) {
  if (cfg->env->qx) {
    qxsrv_step(cfg->env->qx, cfg, srvrun_now_ms(cfg));
  }
}

/* The loop's monotonic clock in ms: the step's shared reading inside
 * srvrun_step, a fresh one anywhere else. */
u64 srvrun_now_ms(const srvrun_cfg* cfg) { return srvrun_now_us(cfg) / 1000; }

/* The same reading in us. */
u64 srvrun_now_us(const srvrun_cfg* cfg) {
  const wired_srvrun_env* env = cfg->env;
  return env->step_now_on ? env->step_now_ms * 1000 + env->step_sub_us
                          : clock_mono_us();
}

static void srvrun_step_clock(const srvrun_cfg* cfg) {
  u64 us                = clock_mono_us();
  cfg->env->step_now_ms = us / 1000;
  cfg->env->step_sub_us = (u16)(us % 1000);
  cfg->env->step_now_on = 1;
}

static void srvrun_pump_open_slots(const srvrun_cfg* cfg, srvrun_state* st) {
  srvrun_step_ctx ctx = {cfg, 0, st, srvrun_now_ms(cfg), 0};
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    if (!st->conns[i].closing) {
      srvrun_send_tick_slot(&ctx, (int)i);
    }
  }
}

/* Session-addressed datagrams queued by this step's callbacks (or left from
 * an interrupted prior step) go out before the loop waits again. Once one
 * has, the streams that yielded this tick to it are pumped: they have no
 * deadline of their own to wake the loop (srvrun_poll_timeout_us). */
static void srvrun_drain_then_pump(const srvrun_cfg* cfg, srvrun_state* st) {
  usz n = cfg->env->dgring_n;
  srvrun_dgring_drain(cfg, st, srvrun_now_us(cfg));
  if (cfg->env->dgring_n < n) {
    srvrun_pump_open_slots(cfg, st);
  }
}

void srvrun_step(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, usz nbufs) {
  int ready;
  srvrun_reload_if_requested(cfg, cfg->env);
  srvrun_bcast_drain_self(st); /* other workers' broadcasts */
  srvrun_step_clock(cfg);
  srvrun_polling_ptos(cfg, st);
  srvrun_udpq_flush(cfg->env); /* a timer's hook may have sent */
  ready = srvrun_wait_input(cfg, st);
  srvrun_step_clock(cfg); /* the wait may have slept up to SRVRUN_PTO_MS */
  if (ready) {
    srvrun_recv_serve(cfg, st, bufs, nbufs);
  }
  srvrun_udpq_flush(cfg->env);
  srvrun_qx_step(cfg);
  srvrun_app_step(cfg);
  /* RFC 9002 6.2: evaluate every slot's PTO deadlines on EVERY iteration,
   * not only on a poll timeout -- a steady inbound stream (e.g. the peer's
   * own Handshake PTO probes under the interop amplificationlimit case)
   * kept wait_input returning 1 forever, so the timeout-only fire path
   * never ran: the boot flight's withheld tail was never resent even as
   * the arriving probes kept raising the anti-amplification budget, and
   * the client idled out after 30s. The due checks are cheap integer
   * compares per slot; deadlines re-arm on any real send, so firing here
   * cannot double-probe a round. */
  cfg->env->tick_us = srvrun_now_us(cfg);
  srvrun_fire_ptos(cfg, st);
  srvrun_drain_then_pump(cfg, st);
  srvrun_udpq_flush(cfg->env);
  srvrun_rxdrop_poll(cfg, srvrun_now_ms(cfg));
  cfg->env->step_now_on = 0;
}

/* Point each batch slot at env's own storage. */
static void srvrun_rx_init(wired_srvrun_env* env, mmsg_buf* bufs) {
  for (usz i = 0; i < SRVRUN_RX_BATCH; i++) {
    bufs[i].buf = wired_mspan_of(env->rxstorage[i], sizeof env->rxstorage[i]);
  }
}

/* The CID index hash key. getrandom fails only on EINTR in practice, so
 * retry; after that use 0 (the unkeyed hash, still correct) rather than a
 * partly written seed. */
static u32 srvrun_table_seed(void) {
  u32 seed;
  for (int i = 0; i < 3; i++) {
    if (rng_bytes((u8*)&seed, sizeof seed)) {
      return seed;
    }
  }
  return 0;
}

/* Receive datagrams until told to stop, then the shutdown drain
 * (srvrun_shut_drain, RFC 9114 5.2) before returning. */
void srvrun_loop(const srvrun_cfg* cfg) {
  srvrun_state st = {cfg->env->table, cfg->env->conns};
  mmsg_buf     bufs[SRVRUN_RX_BATCH];
  conntable_init(st.table, WIRED_CONNTABLE_CAP);
  conntable_seed(st.table, WIRED_CONNTABLE_CAP, srvrun_table_seed());
  srvrun_rx_init(cfg->env, bufs);
  while (!srvrun_shutdown_requested()) {
    srvrun_step(cfg, &st, bufs, SRVRUN_RX_BATCH);
  }
  srvrun_shut_drain(cfg, &st, bufs);
}

/* Arm SIGHUP only when a cert path was given (cfg.cert_path unset means
 * reload is disabled, so there is nothing to reload into). */
void srvrun_install_sighup(const srvrun_cfg* cfg) {
  if (!cfg->cert_path) {
    return;
  }
  if (!wired_sighup_install(srvrun_sighup_handler)) {
    WIRED_LOG("SIGHUP install failed, no cert reload\n");
  }
}
