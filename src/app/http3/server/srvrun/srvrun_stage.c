#include "app/http3/server/srvrun/srvrun_impl.h"

static void srvrun_stage_reset(wired_srvrun_env* e);
static void srvrun_stage_batch(
    i64 fd, const wired_srvrun_env* e, wired_span all);
static void srvrun_stage_tx_multi(const srvrun_cfg* cfg);
static int  srvrun_stage_room(const wired_srvrun_env* e, usz n);
static int  srvrun_stage_same_path(
    const wired_srvrun_env* e, const srvrun_pth* p);
static int srvrun_stage_extends(
    const wired_srvrun_env* e, const srvrun_pth* p, usz n, int unmarked);
static int srvrun_stage_bypass(
    const srvrun_cfg* cfg, const srvrun_conn* c, wired_span pkt);

/* --- GSO staging: sealed datagrams batched into one sendmsg ------------- */

static void srvrun_stage_reset(wired_srvrun_env* e) {
  e->gso_count    = 0;
  e->gso_len      = 0;
  e->gso_seg_size = 0;
}

/* negative errno: no UDP_SEGMENT on this route or socket (udp(7)): EIO where
 * the kernel cannot leave the checksums to the device, EOPNOTSUPP. EINVAL is
 * not one: kernels give it also for a segment larger than the MTU. */
#define SRVRUN_GSO_EIO (-5)
#define SRVRUN_GSO_EOPNOTSUPP (-95)

void srvrun_gso_note(wired_srvrun_env* e, i64 r) {
  e->gso_off |= (r == SRVRUN_GSO_EIO) | (r == SRVRUN_GSO_EOPNOTSUPP);
}

static i64 srvrun_gso_sendmsg(
    i64 fd, const sockaddr* to, wired_span all, u16 seg, int tos) {
  return tos < 0 ? wired_udp_send_gso(fd, to, all, seg)
                 : wired_udp_send_gso_tos(fd, to, all, seg, (u8)tos);
}

i64 srvrun_gso_send(
    wired_srvrun_env* e,
    i64               fd,
    const sockaddr*   to,
    wired_span        all,
    u16               seg,
    int               tos) {
  i64 r = SRVRUN_GSO_EOPNOTSUPP;
  if (!e->gso_off) {
    r = srvrun_gso_sendmsg(fd, to, all, seg, tos);
    srvrun_gso_note(e, r);
  }
  return r;
}

static void srvrun_stage_batch(
    i64 fd, const wired_srvrun_env* e, wired_span all) {
  u16 seg = (u16)e->gso_seg_size;
  if (e->gso_unmarked) {
    wired_udp_send_batch_tos(fd, &e->gso_peer, all, seg, 0);
    return;
  }
  wired_udp_send_batch(fd, &e->gso_peer, all, seg);
}

/* Multi-segment wire-out: one UDP GSO sendmsg for the whole batch, or --
 * when the kernel refuses it (negative return) -- a sendto per segment. An
 * unmarked batch carries a Not-ECT TOS cmsg (RFC 9000 13.4.2.2). Either way it
 * is one flush. */
static void srvrun_stage_tx_multi(const srvrun_cfg* cfg) {
  wired_srvrun_env* e   = cfg->env;
  wired_span        all = wired_span_of(e->gso_stage, e->gso_len);
  i64               fd  = srvrun_stage_fd(cfg, e);
  int               tos = e->gso_unmarked ? 0 : -1;
  e->tx_flush_count++;
  if (srvrun_gso_send(e, fd, &e->gso_peer, all, (u16)e->gso_seg_size, tos) >=
      0) {
    return;
  }
  srvrun_stage_batch(fd, e, all);
}

/* Flush the staged batch to the wire: a single staged datagram goes out the
 * ordinary srvrun_tx path, several leave as one GSO sendmsg. No-op when the
 * stage is empty. Per-datagram bookkeeping (qlog, send_count) already
 * happened at staging time (srvrun_send_staged). */
void srvrun_stage_flush(const srvrun_cfg* cfg) {
  wired_srvrun_env* e = cfg->env;
  if (e->gso_count == 0) {
    return;
  }
  if (e->gso_count == 1) {
    srvrun_tx_ecn(
        cfg, srvrun_stage_fd(cfg, e), &e->gso_peer,
        wired_span_of(e->gso_stage, e->gso_len), e->gso_unmarked);
  } else {
    srvrun_stage_tx_multi(cfg);
  }
  srvrun_stage_reset(e);
}

/* 1 if a pkt.n-byte datagram still has stage room: batch open, not full,
 * and no larger than the batch's segment size (a smaller one is GSO's one
 * legal short tail -- srvrun_stage_put closes the batch right after it). */
static int srvrun_stage_room(const wired_srvrun_env* e, usz n) {
  return e->gso_count != 0 && e->gso_count < SRVRUN_GSO_SEGS &&
         n <= e->gso_seg_size;
}

/* 1 if p sends from the open batch's socket to its address:port. */
static int srvrun_stage_same_path(
    const wired_srvrun_env* e, const srvrun_pth* p) {
  return p->tx_fd == e->gso_fd && p->peer.port_be == e->gso_peer.port_be &&
         ct_diffn(p->peer.addr, e->gso_peer.addr, 16) == 0;
}

/* 1 if the open batch takes an n-byte datagram of path p with this ECN mark
 * (one sendmsg carries one TOS, so a mark change splits the stage). */
static int srvrun_stage_extends(
    const wired_srvrun_env* e, const srvrun_pth* p, usz n, int unmarked) {
  return srvrun_stage_room(e, n) && srvrun_stage_same_path(e, p) &&
         e->gso_unmarked == unmarked;
}

/* Stage one sealed datagram for c's peer. A datagram that cannot extend the
 * open batch (different peer, socket or ECN mark, larger than the segment size,
 * or the batch is full) flushes it first and opens a new one; a
 * shorter-than-segment datagram joins as the batch's legal short tail and
 * closes it. */
void srvrun_stage_put(
    const srvrun_cfg* cfg, const srvrun_conn* c, wired_span pkt) {
  const srvrun_pth* p        = &c->pth[c->l.txp];
  wired_srvrun_env* e        = cfg->env;
  int               unmarked = srvrun_ecn_unmarked(cfg, c);
  if (!srvrun_stage_extends(e, p, pkt.n, unmarked)) {
    srvrun_stage_flush(cfg);
    e->gso_seg_size = pkt.n;
    e->gso_peer     = p->peer;
    e->gso_fd       = p->tx_fd;
    e->gso_unmarked = unmarked;
  }
  bytes_memcpy(e->gso_stage + e->gso_len, pkt.p, pkt.n);
  e->gso_len += pkt.n;
  e->gso_count++;
  if (pkt.n < e->gso_seg_size) {
    srvrun_stage_flush(cfg);
  }
}

/* srvrun_send, except the wire syscall is deferred into the env's GSO stage
 * (srvrun_stage_flush sends it); the per-datagram bookkeeping happens now.
 * AF_XDP has its own TX path with no GSO, so it sends immediately. Staged
 * packets can leave the wire AFTER a direct srvrun_send issued later in the
 * same pump pass (e.g. DATA_BLOCKED) -- plain datagram reordering, which
 * any QUIC peer already tolerates (RFC 9000 12.3). */
/* 1 iff pkt skips the GSO stage for srvrun_send: AF_XDP, an empty packet,
 * or a closing connection (srvrun_send's own gate drops it). */
static int srvrun_stage_bypass(
    const srvrun_cfg* cfg, const srvrun_conn* c, wired_span pkt) {
  return cfg->xdp || pkt.n == 0 || c->closing;
}

void srvrun_send_staged(
    const srvrun_cfg* cfg, srvrun_conn* c, wired_span pkt, const char* what) {
  (void)what;
  if (srvrun_stage_bypass(cfg, c, pkt)) {
    srvrun_send(cfg, c, pkt, what);
    return;
  }
  if (!srvrun_send_spend(cfg, c, pkt.n)) {
    return; /* RFC 9000 8: over the unvalidated path's budget */
  }
  srvrun_stage_put(cfg, c, pkt);
  srvrun_qlog_sent(cfg, c, pkt.n);
  WIRED_LOG(what);
  g_srvrun_send_count++;
  g_srvrun_tx_max_len = (usz)u64_max(g_srvrun_tx_max_len, pkt.n);
}
