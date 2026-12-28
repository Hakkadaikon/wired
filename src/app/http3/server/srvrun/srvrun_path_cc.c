#include "app/http3/server/srvrun/srvrun_impl.h"

/* a and b differ at most in the peer's port (same local socket and peer
 * address) -- k equal to the last validated path included. */
int srvrun_path_port_only(const pathsel_key* a, const pathsel_key* b) {
  return a->fd == b->fd && ct_diffn(a->peer.addr, b->peer.addr, 16) == 0;
}

/* RFC 9000 9.4: k (the send path or the target about to become it) has
 * just been validated. Unless only the peer's port changed from the last
 * validated path, the congestion controller and RTT estimator restart at
 * their initial values, and packets already sent (on the old path) stop
 * feeding them (srvrun_cc_range / srvrun_feed_acks: cc_from_pn). What the
 * pacer was owed for them, and the send time it had set, go too: at the new
 * path's initial rate the debt could silence the streams for seconds. */
void srvrun_path_cc_restart(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  srvrun_pth* p = &c->pth[c->l.txp];
  if (srvrun_path_port_only(&p->path.last_valid, k)) {
    return;
  }
  cc_init_algo(&p->cc, srvrun_cc_algo(cfg));
  hystart_init(&p->hs);
  rtt_init(&p->rtt);
  p->srtt_ms        = 0;
  p->latest_rtt_ms  = 0;
  p->pace_debt      = 0;
  p->next_send_ms   = 0;
  p->mig.cc_from_pn = srvloop_next_key(&c->l, c->l.txp);
}

/* None is open: the path that validates is the one that may carry the end of
 * the connection (srvrun_mp_held). 0, the handshake's, without one. */
static int srvrun_mp_pending_slot(const srvrun_conn* c) {
  int best = srvrun_mp_other(c, -1, MPATH_VALIDATING);
  return best < 0 ? 0 : best;
}

/* The best open path's slot (srvrun_mp_other_open). */
int srvrun_mp_open_slot(const srvrun_conn* c) {
  int best = srvrun_mp_other_open(c, -1);
  return best < 0 ? srvrun_mp_pending_slot(c) : best;
}

/* Slot i is open and answers. */
static int srvrun_mp_answers(const srvrun_conn* c, int i) {
  return c->mp.slot[i].st == MPATH_OPEN && !c->pth[i].skipped;
}

/* Where packets go that no rule sends elsewhere: back on the path of the
 * datagram being processed if that one is open and not skipped, else on the
 * best open one. A tick has no datagram (in_step 0). */
static void srvrun_mp_tx_choose(srvrun_conn* c, int in_step) {
  int back = in_step && srvrun_mp_answers(c, c->l.rxp);
  c->l.txp = back ? c->l.rxp : (u8)srvrun_mp_open_slot(c);
}

void srvrun_mp_tx_default(srvrun_conn* c, int in_step) {
  if (c->mp.n > 1) {
    srvrun_mp_tx_choose(c, in_step);
    c->l.ackst.ack_own = srvrun_mps_own_acks(c);
  }
}

static usz srvrun_inflight_bytes_slot(const srvrun_conn* c, int slot) {
  usz total = 0;
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    total += c->resp[i].in_use *
             wired_sendsess_inflight_slot(&c->resp[i].sess, slot);
  }
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    total += c->wtsend[i].in_use *
             wired_sendsess_inflight_slot(&c->wtsend[i].sess, slot);
  }
  return total;
}

static void srvrun_mp_acct_take(srvrun_conn* c, int slot) {
  usz n                      = srvrun_inflight_bytes_slot(c, slot);
  c->pth[slot].acct_inflight = n;
  c->pth[0].acct_inflight -= n;
}

/* pth[0].acct_inflight holds the STREAM bytes in flight on all paths: give the
 * other paths theirs. One that was not opened has none. */
void srvrun_mp_acct_split(srvrun_conn* c) {
  for (int i = 1; i < c->mp.n; i++) {
    if (c->mp.slot[i].st > MPATH_IDLE) {
      srvrun_mp_acct_take(c, i);
    }
  }
}

/* 1 while HyStart++ governs this connection's growth: the INITIAL
 * Reno/Cubic slow start only (RFC 9406 4.3) -- ssthresh is still its
 * initial infinity, so no loss and no HyStart++ exit has happened yet. BBR's
 * ack bytes feed its own model, never slow-start growth. */
static int srvrun_hystart_paces(const srvrun_pth* p) {
  return p->cc.algo != CC_ALGO_BBR && p->cc.ssthresh == ~(u64)0;
}

/* The bytes to credit cc_on_ack with: HyStart++'s CSS growth divisor
 * (hystart_acked) while Reno/Cubic are still in slow start. */
u64 srvrun_css_acked(const srvrun_pth* p, u64 bytes) {
  return srvrun_hystart_paces(p) ? hystart_acked(&p->hs, bytes) : bytes;
}

/* Feed the step's one RTT sample (srvrun_ackstep_rtt, RFC 9406 4.2) to
 * the slow-start exit detector; on the verdict, end slow start by dropping
 * ssthresh to the current window. The key pn names the path. Round boundary:
 * the next pn to be sent on it. Does NOT touch the RTT estimator, which takes
 * its own sample per step from the largest acknowledged (RFC 9002 5.1,
 * srvrun_rec_on_acks). */
void srvrun_hystart_ack(srvrun_conn* c, u64 pn, u64 sent_ms, u64 now) {
  int         slot = pnkey_slot(pn);
  srvrun_pth* p    = &c->pth[slot];
  if (!srvrun_hystart_paces(p)) {
    return;
  }
  if (hystart_sample(
          &p->hs, now - sent_ms, pn, srvloop_next_key(&c->l, slot))) {
    p->cc.ssthresh = p->cc.cwnd;
  }
}

/* RFC 8899 5.1.2 MAX_PLPMTU toward p's peer: what the local link carries
 * (PMTU_MAX when the kernel cannot tell). With DF clear (no_df) a probe
 * above the path MTU may arrive fragmented and be acked, validating a size
 * the path cannot carry whole (RFC 9000 14), so the search stays at
 * BASE_PLPMTU. */
static usz srvrun_pmtu_link(const srvrun_pth* p, int no_df) {
  usz link = no_df ? PMTU_BASE : wired_udp_path_mtu(&p->peer);
  return link ? link : PMTU_MAX;
}

/* RFC 8899 3.5/5.1.2: p's search starts over for its current peer -- the
 * handshake (or the new path's validation) confirmed BASE_PLPMTU, up to
 * srvrun_pmtu_link. */
void srvrun_pmtu_start(srvrun_pth* p, int no_df) {
  pmtu_init(&p->pmtu);
  pmtu_set_max(&p->pmtu, srvrun_pmtu_link(p, no_df));
  srvrun_pmtu_probe_clear(p);
}

/* RFC 8899 3 / RFC 9000 14.2: the PLPMTU belongs to one local/remote
 * address pair. The send path moving from `from` to another pair (a peer
 * port change alone keeps it, as for the congestion controller, RFC 9000
 * 9.4) restarts the search at BASE_PLPMTU and re-slices at the base MPS
 * until the new path validates a larger size. */
void srvrun_pmtu_path_reset(
    srvrun_conn* c, const pathsel_key* from, const pathsel_key* to, int no_df) {
  if (srvrun_path_port_only(from, to)) {
    return;
  }
  srvrun_pmtu_start(&c->pth[c->l.txp], no_df);
  srvrun_pmtu_rechunk(c, c->l.txp);
}
