#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/packet/frame/frame/mpfr.h"

/* --- RFC 10069 3.2.1: connection IDs for every path the client may open ---
 *
 * A path needs an ID from both sides before its first packet, so each path ID
 * both limits permit gets its two at once: when the extension takes effect,
 * and when a limit rises. */

/* The path of slot i can still be used. */
static int srvrun_mp_usable(const mpath_slot* s) {
  return s->st != MPATH_FREE && s->st != MPATH_RETAINED;
}

/* Slot i lacks an ID, and the client accepts one (RFC 10069 3.2.1). */
static int srvrun_mp_lacks(const srvrun_conn* c, int i) {
  const mpath_slot* s = &c->mp.slot[i];
  return c->pth[i].mig.next < 2 && srvrun_mp_usable(s) &&
         s->id <= mpath_limit(&c->mp);
}

/* Slot i lacks an ID and comes before slot best (0 = none yet). */
static int srvrun_mp_next(const srvrun_conn* c, int i, int best) {
  return srvrun_mp_lacks(c, i) &&
         (!best || c->mp.slot[i].id < c->mp.slot[best].id);
}

/* The slot to issue for now: the lowest path ID first, so that there is never
 * a gap (RFC 10069 3.2.1); 0 when nothing is missing. Path ID 0 has its IDs
 * from the handshake. */
static int srvrun_mp_issue_slot(const srvrun_conn* c) {
  int best = 0;
  for (int i = 1; i < c->mp.n; i++) {
    if (srvrun_mp_next(c, i, best)) {
      best = i;
    }
  }
  return best;
}

static int srvrun_mp_issue_one(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  int i = srvrun_mp_issue_slot(c);
  return i ? srvrun_own_issue(ctx, c, i, (int)c->pth[i].mig.next) : 0;
}

/* The frame can be kept until ACKed; the rest waits for a later step. */
static int srvrun_mp_issue_ok(srvrun_conn* c) {
  return !c->closing && !c->l.peer_closed && srvrun_rst_room(c);
}

void srvrun_mp_issue(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  int r = 1;
  while (r && srvrun_mp_issue_ok(c)) {
    r = srvrun_mp_issue_one(ctx, c);
    srvrun_own_reindex(ctx, r);
  }
}

/* RFC 9000 13.3 by analogy with MAX_STREAMS: only the newest limit is sent
 * again when lost. */
void srvrun_mp_send_max(const srvrun_cfg* cfg, srvrun_conn* c) {
  mpfr_pair f = {MPFR_MAX_PATH_ID, {c->mp.local_max, 0}};
  u8        pl[16];
  usz       n = mpfr_pair_encode(pl, sizeof pl, &f);
  srvrun_rst_forget(c, pl, 2); /* the two bytes of the type */
  srvrun_send_kept(cfg, c, pl, n, "MAX_PATH_ID sent\n");
}
