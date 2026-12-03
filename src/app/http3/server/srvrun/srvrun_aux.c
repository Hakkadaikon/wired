#include "app/http3/server/srvrun/srvrun_impl.h"

/* The aux listener (wired_srvrun_opt.aux_port): a second UDP socket whose
 * connections reply through it (srvrun_conn.tx_fd, as for the
 * preferred-address socket) and are marked srvrun_conn.aux. */

/* Both listeners keep at least one slot, and the run is not AF_XDP (its
 * driver receives and sends past every socket, as srvrun_pref_wanted). */
static int srvrun_aux_ok(const srvrun_cfg* cfg, const wired_srvrun_opt* opt) {
  u16 n = opt->aux_conns;
  return !cfg->xdp && n >= 1 && n < WIRED_CONNTABLE_CAP;
}

static int srvrun_aux_open(srvrun_cfg* cfg, const wired_srvrun_opt* opt) {
  i64 fd = srvrun_listen_new(opt->aux_port, opt);
  if (fd < 0) {
    return 0;
  }
  cfg->env->aux_fd  = fd;
  cfg->env->aux_cap = opt->aux_conns;
  return 1;
}

int srvrun_aux_listen(srvrun_cfg* cfg, const wired_srvrun_opt* opt) {
  cfg->env->aux_cap = 0; /* a reused env must not carry a stale share */
  if (!opt->aux_port) {
    return 1;
  }
  if (!srvrun_aux_ok(cfg, opt)) {
    WIRED_LOG("aux_port refused: aux_conns out of range or AF_XDP\n");
    return 0;
  }
  return srvrun_aux_open(cfg, opt);
}

int srvrun_rx_aux(const srvrun_cfg* cfg) {
  return cfg->env->aux_fd && cfg->env->rx_fd == cfg->env->aux_fd;
}

usz srvrun_pool_cap(const wired_srvrun_env* env, int aux) {
  return aux ? env->aux_cap : WIRED_CONNTABLE_CAP - env->aux_cap;
}

/* Live slots on listener aux. */
static usz srvrun_pool_live(const srvrun_state* st, int aux) {
  usz n = 0;
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    n += st->table[i].live && st->conns[i].aux == aux;
  }
  return n;
}

int srvrun_pool_full(const srvrun_step_ctx* ctx) {
  int aux = srvrun_rx_aux(ctx->cfg);
  return ctx->cfg->env->aux_fd &&
         srvrun_pool_live(ctx->st, aux) >= srvrun_pool_cap(ctx->cfg->env, aux);
}

/* Append fd at fds[n] and count it only when open (non-zero). */
static usz srvrun_fd_put(i64* fds, usz n, i64 fd) {
  fds[n] = fd;
  return n + (fd != 0);
}

usz srvrun_listen_fds(const srvrun_cfg* cfg, i64 fds[POLL_WAIT_MAX]) {
  fds[0] = cfg->fd;
  return srvrun_fd_put(
      fds, srvrun_fd_put(fds, 1, cfg->env->pref_fd), cfg->env->aux_fd);
}

/* An aux connection holds one WebTransport session (srvrun_wt_conn_full),
 * so once it ends -- either side -- close the connection (H3_NO_ERROR)
 * and free its slot now, not after idle eviction. */
void srvrun_aux_session_ended(const srvrun_cfg* cfg, srvrun_conn* c) {
  if (c->aux) {
    srvrun_send_app_close(cfg, c, H3_NO_ERROR, wired_span_of(0, 0));
  }
}

int wired_server_wt_aux(wired_wt_session* s) {
  srvrun_conn* c = srvrun_session_conn(s);
  return c && c->aux;
}
