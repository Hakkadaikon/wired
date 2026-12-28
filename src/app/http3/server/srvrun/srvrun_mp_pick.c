#include "app/http3/server/srvrun/srvrun_impl.h"

/* Which path carries stream data and DATAGRAMs (RFC 10069 5.5). ACKs, control
 * frames and probes do not ask: they follow srvrun_mp_tx_default. */

/* Slot i may carry data as well as slot open: neither the client's backup if
 * open is not (RFC 10069 4.3), nor silent. */
int srvrun_mp_fits(const srvrun_conn* c, int i, int open) {
  const mpath_slot* s = &c->mp.slot[i];
  return s->st == MPATH_OPEN && !c->pth[i].skipped &&
         s->peer_backup == c->mp.slot[open].peer_backup;
}

/* The better one of slot i and slot best (-1 = none yet). */
static int srvrun_mp_faster(const srvrun_conn* c, int i, int best) {
  return best < 0 || srvrun_mps_cost(c, i) < srvrun_mps_cost(c, best) ? i
                                                                      : best;
}

/* srvrun_mp_fits, and slot i was not tried. */
static int srvrun_mp_untried(const srvrun_conn* c, u32 tried, int i, int open) {
  return !(tried >> i & 1) && srvrun_mp_fits(c, i, open);
}

static int srvrun_mp_fastest(const srvrun_conn* c, u32 tried, int open) {
  int best = -1;
  for (int i = 0; i < c->mp.n; i++) {
    if (srvrun_mp_untried(c, tried, i, open)) {
      best = srvrun_mp_faster(c, i, best);
    }
  }
  return best;
}

/* WIRED_PATH_POLICY_FAILOVER: the path in use, as long as it is as good as any
 * other. */
static int srvrun_mp_failover(const srvrun_conn* c, int open) {
  return srvrun_mp_fits(c, c->mp_data, open) ? c->mp_data
                                             : srvrun_mp_fastest(c, 0, open);
}

/* No path answers, or only one may be used. */
static int srvrun_mp_single(const srvrun_conn* c, u32 tried, int open) {
  if (tried) {
    return -1;
  }
  return c->pth[open].skipped ? open : srvrun_mp_failover(c, open);
}

static int srvrun_mp_best(const srvrun_conn* c, u32 tried) {
  int open = srvrun_mp_open_slot(c);
  return c->mp_failover | c->pth[open].skipped
             ? srvrun_mp_single(c, tried, open)
             : srvrun_mp_fastest(c, tried, open);
}

int srvrun_mp_pick(const srvrun_conn* c, u32 tried) {
  int slot = srvrun_mp_best(c, tried);
  return srvrun_mps_waits(c, slot, tried) ? -1 : slot;
}

int srvrun_mp_data_slot(const srvrun_conn* c) {
  return c->mp.n < 2 ? c->l.txp : srvrun_mp_pick(c, 0);
}
