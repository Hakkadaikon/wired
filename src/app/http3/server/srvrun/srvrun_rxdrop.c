#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/fmt/fmt.h"

/* Datagrams the kernel threw away at the main socket, mostly because the
 * receive buffer was full: nothing else shows them, and to QUIC and to a
 * WebRTC peer they look like loss on the network. */

static void srvrun_rxdrop_log(u32 more, u32 all) {
  char line[80];
  wired_snprintf(
      line, sizeof line, "udp receive drops: new=%u total=%u\n", more, all);
  wired_log_str(line);
}

/* The kernel's count starts with the socket, and wraps. */
static void srvrun_rxdrop_take(wired_srvrun_env* env, u32 all) {
  if (all != env->rxdrop_n) {
    srvrun_rxdrop_log(all - env->rxdrop_n, all);
    env->rxdrop_n = all;
  }
}

static int srvrun_rxdrop_due(const srvrun_cfg* cfg, u64 now_ms) {
  return !cfg->xdp && now_ms - cfg->env->rxdrop_ms >= SRVRUN_RXDROP_MS;
}

void srvrun_rxdrop_poll(const srvrun_cfg* cfg, u64 now_ms) {
  u32 all;
  if (!srvrun_rxdrop_due(cfg, now_ms)) {
    return;
  }
  cfg->env->rxdrop_ms = now_ms;
  if (wired_udp_drops(cfg->fd, &all) >= 0) {
    srvrun_rxdrop_take(cfg->env, all);
  }
}
