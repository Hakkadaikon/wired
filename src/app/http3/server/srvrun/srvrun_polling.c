#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_wt_waiting(const srvrun_conn* c);
static int srvrun_path_waiting(const srvrun_pth* p);
static int srvrun_pth_waiting(const srvrun_conn* c, int slot);
static int srvrun_any_pth_waiting(const srvrun_conn* c);
static int srvrun_timer_waiting(const srvrun_conn* c);
static int srvrun_latch_waiting(const srvrun_conn* c);
static int srvrun_ack_waiting(const srvrun_conn* c, int slot);
static int srvrun_recovery_waiting(const srvrun_conn* c, int slot);
static int srvrun_polling(const srvrun_cfg* cfg);
static int srvrun_bounded_wait_forced(const srvrun_cfg* cfg);
static int srvrun_poll_sockets(const srvrun_cfg* cfg, srvrun_state* st);
static i64 srvrun_poll_fds(const srvrun_cfg* cfg, u64 timeout_us);
static int srvrun_wait_unbounded(const srvrun_cfg* cfg);

/* Serve a recvmmsg batch message by message, in arrival order. One idle
 * sweep and one clock read cover the whole batch; each message's own source
 * address is the peer a fresh slot records (RFC 9000 5.1). */
void srvrun_serve_batch(
    const srvrun_cfg* cfg, srvrun_state* st, const mmsg_buf* bufs, i64 n) {
  u64 now = srvrun_now_ms(cfg);
  srvrun_sweep_idle(cfg, st, now); /* lazy: swept on each arrival */
  for (i64 i = 0; i < n; i++) {
    srvrun_step_ctx ctx = {cfg, &bufs[i].src, st, now, bufs[i].ecn};
    srvrun_serve(&ctx, wired_mspan_of(bufs[i].buf.p, bufs[i].len));
  }
}

/* One receive+serve step: drain up to a batch of waiting datagrams in one
 * recvmmsg (it blocks for the first only, then returns what else is queued)
 * and serve each. Pending SIGHUP is consumed once per step (same granularity
 * as SIGTERM's shutdown flag): a reload lands before the batch is served, so
 * a fresh Initial arriving right after a reload already sees the new
 * identity. */
/* 1 if c needs the poll-timeout tick to keep making progress: a response
 * awaiting ACKs/a queued DATAGRAM (srvrun_has_outbound), or a boot flight
 * awaiting confirm (srvrun_has_boot_outbound). */
/* 1 iff c is up and has a WT app-callback latch pending (srvrun_wt_app_
 * pending's own doc): split out so srvrun_slot_waiting's own branch count
 * stays flat. */
static int srvrun_wt_waiting(const srvrun_conn* c) {
  return c->up && srvrun_wt_app_pending(c);
}

/* RFC 9000 8.2.4/9.4: an outstanding PATH_CHALLENGE needs the tick for its
 * resend and abandon timers. */
static int srvrun_path_waiting(const srvrun_pth* p) {
  return p->path.slot[0].in_use || p->path.slot[1].in_use;
}

/* A WT latch, a closing connection waiting for its reap
 * (srvrun_closing_tick), or a lost confirmation, whose resend waits for its
 * time with nothing in flight (srvrun_reconfirm_slot). */
static int srvrun_timer_waiting(const srvrun_conn* c) {
  return srvrun_wt_waiting(c) || c->closing || srvrun_reconfirm_lost(c);
}

/* An ACK still owed (RFC 9000 13.2.1). */
static int srvrun_ack_waiting(const srvrun_conn* c, int slot) {
  return c->up && c->l.path[slot].app_ack_policy.pending;
}

/* An armed loss timer (RFC 9002 6.1.2), an ACK still owed, or an armed
 * 1-RTT PTO (A.8 -- a DATAGRAM-only flight included, RFC 9221 5.2): all
 * fire from the poll tick. */
static int srvrun_recovery_waiting(const srvrun_conn* c, int slot) {
  return c->pth[slot].loss_time_us || srvrun_ack_waiting(c, slot) ||
         srvrun_pto_armed(c, slot);
}

/* One path's timers: an outstanding challenge, or loss recovery and ACKs. */
static int srvrun_pth_waiting(const srvrun_conn* c, int slot) {
  return srvrun_path_waiting(&c->pth[slot]) || srvrun_recovery_waiting(c, slot);
}

static int srvrun_any_pth_waiting(const srvrun_conn* c) {
  int i = srvrun_pth_next(c, 0);
  while (i < c->mp.n && !srvrun_pth_waiting(c, i)) {
    i = srvrun_pth_next(c, i + 1);
  }
  return i < c->mp.n;
}

/* A timer of one of the paths, in use or not. */
static int srvrun_paths_waiting(const srvrun_conn* c) {
  return srvrun_any_pth_waiting(c) || srvrun_mp_waiting(c);
}

/* srvrun_rst_pending, srvrun_timer_waiting or srvrun_paths_waiting: the
 * latch-style waits, grouped so srvrun_slot_waiting's own || count stays
 * flat. */
static int srvrun_latch_waiting(const srvrun_conn* c) {
  return srvrun_rst_pending(c) || srvrun_timer_waiting(c) ||
         srvrun_paths_waiting(c);
}

int srvrun_slot_waiting(const srvrun_conn* c) {
  return srvrun_has_outbound(c) || srvrun_has_boot_outbound(c) ||
         srvrun_latch_waiting(c);
}

/* Wait for input: block in recvmmsg unless some slot needs the poll-timeout
 * tick (srvrun_slot_waiting), in which case poll with the probe tick so
 * silence still makes progress.
 * @return 1 to receive, 0 when the tick expired instead. */
int srvrun_any_waiting(const srvrun_state* st) {
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    if (srvrun_slot_waiting(&st->conns[i])) {
      return 1;
    }
  }
  return 0;
}

/* Non-blocking receive path: the busy_poll spin loop and the AF_XDP driver
 * both drain without ever waiting in poll(2). */
static int srvrun_polling(const srvrun_cfg* cfg) {
  return cfg->busy_poll || cfg->xdp != 0;
}

/* env->pto_next_ms/pto_spin: the PTO probe deadline for every driver. The
 * polling drivers never sleep in poll(2), so the poll-timeout probe pass in
 * srvrun_step is unreachable for them -- and the blocking driver's timeout
 * branch is just as unreachable for as long as continuous inbound traffic
 * keeps the socket readable within every 25ms window (a live relay under
 * steady voice uploads starved it for 30+ seconds, RFC 9002 6.2's probe
 * never firing). So the clocked pass runs for all drivers; pto_spin paces
 * the clock read below (1 on every 1024th call) for the spin drivers only,
 * since a blocking step already pays at least one syscall per iteration. */
int srvrun_pto_due(const srvrun_cfg* cfg, wired_srvrun_env* env) {
  if (!srvrun_polling(cfg)) {
    return 1;
  }
  env->pto_spin++;
  return (env->pto_spin & 1023u) == 0;
}

/* The clocked probe pass: fire the PTOs on the SRVRUN_PTO_MS cadence
 * regardless of whether poll(2) ever times out (srvrun_pto_due's doc). */
void srvrun_polling_ptos(const srvrun_cfg* cfg, srvrun_state* st) {
  u64 now;
  if (!srvrun_pto_due(cfg, cfg->env)) {
    return;
  }
  now = srvrun_now_ms(cfg);
  if (now < cfg->env->pto_next_ms) {
    return;
  }
  cfg->env->pto_next_ms = now + SRVRUN_PTO_MS;
  srvrun_fire_ptos(cfg, st);
}

/* busy_poll=1 or xdp!=0: the blocking poll(2) itself is replaced by a non-
 * blocking return (the srvrun_any_waiting branch above is kept as-is; only
 * this leaf call changes). The actual non-blocking receive happens at the
 * recv step (srvrun_recv), so there is nothing left to wait for here. */
/* 1 if nothing requires a bounded wait: no response is awaiting ACKs, and
 * this instance owns SIGTERM/SIGHUP so an unbounded blocking recv can still
 * be interrupted. A srvthreads worker keeps SIGTERM/SIGHUP blocked for its
 * whole lifetime (no_signal_handlers), so only a timeout -- never a signal
 * -- can break it out of the loop to observe shutdown; it always takes the
 * bounded path below even with nothing in flight. */
/* A srvthreads worker cannot be signal-interrupted (no_signal_handlers's
 * doc), and a registered per-step hook (on_step) is time-driven: either way
 * the loop must keep its bounded SRVRUN_PTO_MS poll cadence instead of
 * blocking on input, or an idle socket would stall the hook until the next
 * inbound packet. */
static int srvrun_bounded_wait_forced(const srvrun_cfg* cfg) {
  return cfg->no_signal_handlers || cfg->on_step != 0;
}

int srvrun_may_block_unbounded(const srvrun_cfg* cfg, srvrun_state* st) {
  if (srvrun_bounded_wait_forced(cfg)) {
    return 0;
  }
  /* Undrained ring entries need further steps to go out (the per-step drain
   * cap holds the rest back); an unbounded block here would strand them. */
  if (cfg->env->dgring_n) {
    return 0;
  }
  return !srvrun_any_waiting(st);
}

/* One UDP socket and no TCP side (env->qx counts as more fds): the only
 * case whose receive may block in its own recvmmsg. */
int srvrun_single_socket(const srvrun_cfg* cfg) {
  i64 fds[POLL_WAIT_MAX];
  return srvrun_listen_fds(cfg, fds) == 1 && !cfg->env->qx;
}

/* 1 if this step's receive itself sleeps without a bound: the blocking
 * recvmmsg on the single socket with nothing in flight (srvrun_wait_input
 * returned at once). Only then is the step's clock reading stale. */
int srvrun_recv_blocks_unbounded(const srvrun_cfg* cfg, srvrun_state* st) {
  return !srvrun_polling(cfg) && srvrun_single_socket(cfg) &&
         srvrun_may_block_unbounded(cfg, st);
}

/* One poll over every listening socket, plus the TCP side's fds (and its
 * next deadline) when one runs. */
static i64 srvrun_poll_fds(const srvrun_cfg* cfg, u64 timeout_us) {
  i64 fds[POLL_WAIT_MAX];
  usz n = srvrun_listen_fds(cfg, fds);
  if (cfg->env->qx) {
    return qxsrv_poll_wait(
        cfg->env->qx, fds, n, timeout_us, srvrun_now_us(cfg));
  }
  return poll_wait_readable_n(fds, n, timeout_us);
}

/* The bounded readable-wait (one poll syscall). */
static int srvrun_poll_sockets(const srvrun_cfg* cfg, srvrun_state* st) {
  return srvrun_poll_fds(
             cfg, srvrun_poll_timeout_us(cfg->env, st, srvrun_now_us(cfg))) > 0;
}

/* Nothing in flight: the single socket's own blocking recvmmsg is the wait.
 * With more listening sockets each is drained non-blocking
 * (srvrun_recv_serve_one), so wait on all here with no timeout (poll(2)
 * -1), or the idle loop spins. */
static int srvrun_wait_unbounded(const srvrun_cfg* cfg) {
  if (srvrun_single_socket(cfg)) {
    return 1;
  }
  return srvrun_poll_fds(cfg, (u64)-1) > 0;
}

int srvrun_wait_input(const srvrun_cfg* cfg, srvrun_state* st) {
  if (srvrun_polling(cfg)) {
    return 1;
  }
  if (srvrun_may_block_unbounded(cfg, st)) {
    return srvrun_wait_unbounded(cfg);
  }
  return srvrun_poll_sockets(cfg, st);
}
