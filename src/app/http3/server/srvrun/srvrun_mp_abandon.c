#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/packet/frame/frame/mpfr.h"

/* RFC 10069 3.4: the server gives a path up. */

/* The path is not used from now on, and what was sent on it leaves on another
 * one; it is remembered for three PTOs. */
static void srvrun_mp_retire_path(srvrun_conn* c, int slot) {
  c->l.txp = (u8)slot;
  mpath_retain(&c->mp, slot, c->l.now_ms + srvrun_path_abandon_ms(c));
  c->mp.slot[slot].abandon_tx = 1;
  c->pth[slot].skipped        = 1;
  srvrun_mp_rst_move(c, slot, c->l.now_ms);
}

void srvrun_mp_abandon(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err) {
  mpfr_pair f = {MPFR_PATH_ABANDON, {c->mp.slot[slot].id, err}};
  u8        pl[24];
  srvrun_mp_retire_path(c, slot);
  srvrun_mp_tx_default(c, 0);
  srvrun_send_kept(
      cfg, c, pl, mpfr_pair_encode(pl, sizeof pl, &f), "PATH_ABANDON sent\n");
}

int srvrun_mp_poor(const srvrun_cfg* cfg, srvrun_conn* c, int slot) {
  if (srvrun_mp_other_open(c, slot) < 0) {
    return 0;
  }
  srvrun_mp_abandon(cfg, c, slot, SRVRUN_MP_POOR);
  return 1;
}

/* No PATH_CHALLENGE is on its way any more, and none was answered. */
static int srvrun_mp_unanswered(const srvrun_conn* c) {
  return c->mp.slot[c->l.txp].st == MPATH_VALIDATING &&
         !pathsel_probing(&c->pth[c->l.txp].path);
}

void srvrun_mp_check_validation(const srvrun_cfg* cfg, srvrun_conn* c) {
  if (srvrun_mp_unanswered(c)) {
    (void)srvrun_mp_poor(cfg, c, c->l.txp);
  }
}
