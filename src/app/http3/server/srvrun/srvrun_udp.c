#include "app/http3/server/srvrun/srvrun_impl.h"

/* Datagrams on the run's port that are not QUIC's (wired_srvrun_opt.on_udp,
 * wired_server_udp_send). RFC 9443 2: STUN, DTLS and RTP/RTCP all start with
 * a byte whose QUIC Bit (RFC 9000 17.2, 17.3) is clear. */
#define SRVRUN_UDP_QUIC_BIT 0x40

void srvrun_udp_take(const srvrun_cfg* cfg, const wired_srvrun_opt* opt) {
  wired_srvrun_env* env = cfg->env;
  env->on_udp           = opt->on_udp;
  env->on_udp_ctx       = opt->on_udp_ctx;
  env->udp_fd           = cfg->fd;
  env->udp_xdp          = cfg->xdp;
  env->udpq.n = env->udpq.len = 0;
  env->rxdrop_n               = 0;
  env->gso_off                = 0;
  if (opt->on_udp) {
    cfg->id->no_grease_quic_bit = 1; /* RFC 9443 3 */
  }
}

/* The hook is set, and the datagram came in on the socket
 * wired_server_udp_send answers from. */
static int srvrun_udp_on(const srvrun_cfg* cfg) {
  return cfg->env->on_udp && srvrun_rx_fd(cfg) == cfg->fd;
}

static int srvrun_udp_foreign(wired_mspan dg) {
  return dg.n && !(dg.p[0] & SRVRUN_UDP_QUIC_BIT);
}

int srvrun_udp_taken(const srvrun_step_ctx* ctx, wired_mspan dg) {
  const wired_srvrun_env* env = ctx->cfg->env;
  if (!srvrun_udp_on(ctx->cfg) || !srvrun_udp_foreign(dg)) {
    return 0;
  }
  env->on_udp(env->on_udp_ctx, ctx->now_ms, ctx->peer, dg);
  return 1;
}

static int srvrun_udp_out(
    wired_srvrun_env* env, const sockaddr* to, u8 dscp, wired_span dg) {
  return env->udp_xdp ? wired_srvxdp_send(env->udp_xdp, to, dg) > 0
                      : srvrun_udpq_put(env, to, dscp, dg);
}

int wired_server_udp_send(const sockaddr* to, u8 dscp, wired_span dg) {
  wired_srvrun_env* env = srvrun_caller_env();
  return env->udp_fd && dg.n && srvrun_udp_out(env, to, dscp, dg);
}
