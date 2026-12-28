#include "app/http3/server/srvrun/srvrun_impl.h"

/* The policies under measurement (wired_srvrun_opt.path_policy from
 * WIRED_PATH_POLICY_RATE on): what differs between them. */

/* The bytes in flight on path slot and one packet more. */
static u64 srvrun_mps_load(const srvrun_conn* c, int slot) {
  return srvrun_bytes_in_flight(c, slot) + srvrun_pkt_max(c);
}

static u64 srvrun_mps_rtt(const srvrun_conn* c, int slot) {
  return c->pth[slot].rtt.smoothed_rtt;
}

/* How full the window is. Filled evenly, the paths carry data in proportion to
 * window per round trip, which is their rate. */
static u64 srvrun_mps_fill(const srvrun_conn* c, int slot) {
  return (srvrun_mps_load(c, slot) << 16) / u64_max(c->pth[slot].cc.cwnd, 1);
}

/* When a packet sent now arrives, us: half a round trip after what is in flight
 * went through at window per round trip. */
static u64 srvrun_mps_arrival(const srvrun_conn* c, int slot) {
  u64 rtt = srvrun_mps_rtt(c, slot);
  return rtt / 2 + ((srvrun_mps_fill(c, slot) * rtt) >> 16);
}

/* The less of the window is free, the higher. */
static u64 srvrun_mps_taken(const srvrun_conn* c, int slot) {
  return ((u64)1 << 40) + srvrun_mps_load(c, slot) - c->pth[slot].cc.cwnd;
}

u64 srvrun_mps_cost(const srvrun_conn* c, int slot) {
  static u64 (*const by[])(const srvrun_conn*, int) = {
      [WIRED_PATH_POLICY_RTT]       = srvrun_mps_rtt,
      [WIRED_PATH_POLICY_FAILOVER]  = srvrun_mps_rtt,
      [WIRED_PATH_POLICY_RATE]      = srvrun_mps_arrival,
      [WIRED_PATH_POLICY_EVEN]      = srvrun_mps_fill,
      [WIRED_PATH_POLICY_REDUNDANT] = srvrun_mps_rtt,
      [WIRED_PATH_POLICY_AFFINITY]  = srvrun_mps_taken,
      [WIRED_PATH_POLICY_OWN_ACK]   = srvrun_mps_rtt,
  };
  return by[c->mp_policy % (sizeof by / sizeof by[0])](c, slot);
}

/* WIRED_PATH_POLICY_RATE: wait for a faster path instead of using slot. */

/* What response r has left; a response that is not whole yet has no end. */
static u64 srvrun_mps_resp_left(const srvrun_resp* r) {
  u64 left = r->sess.q.len - r->sess.q.cur;
  return r->in_use ? left + ((u64)(r->streaming != 0) << 32) : 0;
}

/* Unsent stream bytes of c. */
static u64 srvrun_mps_left(const srvrun_conn* c) {
  u64 left = 0;
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    left += srvrun_mps_resp_left(&c->resp[i]);
  }
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    const wired_sendq* q = &c->wtsend[i].sess.q;
    left += c->wtsend[i].in_use ? q->len - q->cur : 0;
  }
  return left;
}

/* When all that is left has arrived over path slot, us, starting with its next
 * free window. */
static u64 srvrun_mps_drained(const srvrun_conn* c, int slot, u64 left) {
  u64 rtt = srvrun_mps_rtt(c, slot);
  return rtt + rtt / 2 + left * rtt / u64_max(c->pth[slot].cc.cwnd, 1);
}

static int srvrun_mps_beaten(const srvrun_conn* c, int slot, u32 full) {
  u64 left = srvrun_mps_left(c), at = srvrun_mps_arrival(c, slot);
  int beaten = 0;
  for (int i = 0; i < c->mp.n; i++) {
    beaten |= (full >> i & 1) && srvrun_mps_drained(c, i, left) < at;
  }
  return beaten;
}

int srvrun_mps_waits(const srvrun_conn* c, int slot, u32 full) {
  return c->mp_policy == WIRED_PATH_POLICY_RATE && slot >= 0 && full &&
         srvrun_mps_beaten(c, slot, full);
}

/* WIRED_PATH_POLICY_REDUNDANT: what a stream has in flight goes out once more
 * on another path when nothing new is left to send. */

/* Entry e of s's log holds bytes that were not copied yet. */
static int srvrun_mps_uncopied(
    const wired_sendsess* s, const wired_sent_slice* e) {
  return e->inflight && e->pn != PNKEY_LOST && e->sl.len &&
         e->sl.offset >= s->copy_at;
}

/* a comes before the entry at index best (-1 = none yet) in the stream. */
static int srvrun_mps_before(const wired_sendsess* s, usz a, int best) {
  return best < 0 || s->log[a].sl.offset < s->log[best].sl.offset;
}

static int srvrun_mps_copy_next(const wired_sendsess* s) {
  int best = -1;
  for (usz i = 0; i < s->log_hi; i++) {
    if (srvrun_mps_uncopied(s, &s->log[i]) && srvrun_mps_before(s, i, best)) {
      best = (int)i;
    }
  }
  return best;
}

/* The copy that may leave on the send path now, -1 if none. */
static int srvrun_mps_copy_find(const srvrun_conn* c, const wired_sendsess* s) {
  int i = wired_sendq_all_sent(&s->q) ? srvrun_mps_copy_next(s) : -1;
  return i >= 0 && pnkey_slot(s->log[i].pn) != c->l.txp ? i : -1;
}

static int srvrun_mps_copy_at(const srvrun_conn* c, const wired_sendsess* s) {
  return c->mp_policy == WIRED_PATH_POLICY_REDUNDANT
             ? srvrun_mps_copy_find(c, s)
             : -1;
}

int srvrun_mps_copy_waits(const srvrun_conn* c, const wired_sendsess* s) {
  return srvrun_mps_copy_at(c, s) >= 0;
}

int srvrun_mps_copy(
    const srvrun_conn* c, wired_sendsess* s, wired_sendq_slice* out) {
  int i = srvrun_mps_copy_at(c, s);
  if (i < 0) {
    return 0;
  }
  *out       = s->log[i].sl;
  s->copy_at = out->offset + out->len;
  return 1;
}

/* WIRED_PATH_POLICY_AFFINITY: a stream stays on the path it began on. */

/* s has a path, and that one can be used. */
static int srvrun_mps_bound(const srvrun_conn* c, const wired_sendsess* s) {
  return s->path1 && srvrun_mp_fits(c, s->path1 - 1, srvrun_mp_open_slot(c));
}

int srvrun_mps_here(const srvrun_conn* c, const wired_sendsess* s) {
  if (c->mp_policy != WIRED_PATH_POLICY_AFFINITY || c->mp.n < 2) {
    return 1;
  }
  return c->l.txp ==
         (srvrun_mps_bound(c, s) ? s->path1 - 1 : srvrun_mp_pick(c, 0));
}

/* WIRED_PATH_POLICY_OWN_ACK: one bit per path whose acknowledgements leave on
 * it. A path that is no longer open cannot carry its own (RFC 10069 3.4). */
u8 srvrun_mps_own_acks(const srvrun_conn* c) {
  u8 slots = 0;
  for (int i = 0; i < c->mp.n; i++) {
    slots |= (u8)((c->mp.slot[i].st == MPATH_OPEN) << i);
  }
  return c->mp_policy == WIRED_PATH_POLICY_OWN_ACK ? slots : 0;
}
