#include "app/http3/server/srvrun/srvrun_impl.h"

/* Datagrams that are not QUIC's, on their way out: consecutive ones of one
 * size for one peer leave in one sendmsg with UDP_SEGMENT (udp(7)), as
 * QUIC's do (srvrun_stage.c). The wire carries the same datagrams. */

static int srvrun_udpq_same_peer(const srvrun_udpq* q, const sockaddr* to) {
  return to->port_be == q->to.port_be && to->scope_id == q->to.scope_id &&
         ct_diffn(to->addr, q->to.addr, 16) == 0;
}

/* One more of n octets fits. Only the last of a run may be shorter. */
static int srvrun_udpq_room(const srvrun_udpq* q, usz n) {
  return (q->n != 0) & (q->n < SRVRUN_UDPQ_SEGS) & (n <= q->seg) &
         (q->len + n <= SRVRUN_UDPQ_CAP);
}

static int srvrun_udpq_extends(
    const srvrun_udpq* q, const sockaddr* to, u8 dscp, usz n) {
  return srvrun_udpq_room(q, n) && dscp == q->dscp &&
         srvrun_udpq_same_peer(q, to);
}

/* One by one. One that the kernel refuses, as EMSGSIZE for what is larger
 * than the path's MTU, does not keep the ones after it. */
static void srvrun_udpq_each(const wired_srvrun_env* env, u8 tos) {
  const srvrun_udpq* q = &env->udpq;
  for (usz off = 0; off < q->len; off += q->seg) {
    usz n = u64_min(q->seg, q->len - off);
    (void)wired_udp_send_tos(
        env->udp_fd, &q->to, wired_span_of(q->buf + off, n), tos);
  }
}

/* The DSCP is the upper six bits; the ECN field stays Not-ECT. The kernel
 * takes a run as a whole or not at all. */
static void srvrun_udpq_out(const wired_srvrun_env* env) {
  const srvrun_udpq* q   = &env->udpq;
  wired_span         all = wired_span_of(q->buf, q->len);
  u8                 tos = (u8)(q->dscp << 2);
  if (q->n < 2 ||
      wired_udp_send_gso_tos(env->udp_fd, &q->to, all, (u16)q->seg, tos) < 0) {
    srvrun_udpq_each(env, tos);
  }
}

void srvrun_udpq_flush(wired_srvrun_env* env) {
  if (env->udpq.n) {
    srvrun_udpq_out(env);
    env->udpq.n = env->udpq.len = 0;
  }
}

static void srvrun_udpq_add(
    wired_srvrun_env* env, const sockaddr* to, u8 dscp, wired_span dg) {
  srvrun_udpq* q = &env->udpq;
  if (!srvrun_udpq_extends(q, to, dscp, dg.n)) {
    srvrun_udpq_flush(env);
    q->to   = *to;
    q->dscp = dscp;
    q->seg  = dg.n;
  }
  bytes_memcpy(q->buf + q->len, dg.p, dg.n);
  q->len += dg.n;
  q->n++;
  if (dg.n < q->seg) {
    srvrun_udpq_flush(env);
  }
}

/* srvrun_step flushes before it ends, so nothing waits outside of one, nor
 * does what is larger than the store. */
static int srvrun_udpq_waits(const wired_srvrun_env* env, usz n) {
  return env->step_now_on && n <= SRVRUN_UDPQ_CAP;
}

int srvrun_udpq_put(
    wired_srvrun_env* env, const sockaddr* to, u8 dscp, wired_span dg) {
  if (srvrun_udpq_waits(env, dg.n)) {
    srvrun_udpq_add(env, to, dscp, dg);
    return 1;
  }
  srvrun_udpq_flush(env);
  return wired_udp_send_tos(env->udp_fd, to, dg, (u8)(dscp << 2)) > 0;
}
