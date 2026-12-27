#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/packet/frame/frame/mpfr.h"

/* RFC 10069 3.4: either side gives a path up. */

/* The path is not used from now on, and what was sent on it leaves on another
 * one; it is remembered for three PTOs. The client's IDs for it count as
 * retired, without a frame that says so. */
static void srvrun_mp_retire_path(srvrun_conn* c, int slot) {
  c->l.txp = (u8)slot;
  mpath_retain(&c->mp, slot, c->l.now_ms, srvrun_path_abandon_ms(c));
  c->mp.slot[slot].abandon_tx = 1;
  c->pth[slot].skipped        = 1;
  c->pth[slot].pcid           = (peercid){0};
  srvrun_mp_rst_move(c, slot, c->l.now_ms);
}

static usz srvrun_mp_abandon_put(
    const srvrun_conn* c, int slot, u64 err, wired_mspan out) {
  mpfr_pair f = {MPFR_PATH_ABANDON, {c->mp.slot[slot].id, err}};
  return mpfr_pair_encode(out.p, out.n, &f);
}

void srvrun_mp_abandon(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err) {
  u8  pl[24];
  usz n = srvrun_mp_abandon_put(c, slot, err, wired_mspan_of(pl, sizeof pl));
  srvrun_mp_retire_path(c, slot);
  srvrun_mp_tx_default(c, 0);
  srvrun_send_kept(cfg, c, pl, n, "PATH_ABANDON sent\n");
}

/* RFC 10069 3.4: slot's path is the only one left. PATH_ABANDON and
 * CONNECTION_CLOSE leave on it in one packet, the last there: the closing state
 * repeats nothing (srvrun_closing_rx). */
static void srvrun_mp_last(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err) {
  conn_close_frame cc = {0, ERR_NO_ERROR, 0, 0, 0};
  u8               pl[SRVRUN_CLOSE_PL_MAX];
  usz n = srvrun_mp_abandon_put(c, slot, err, wired_mspan_of(pl, sizeof pl));
  n += frame_put_conn_close(pl + n, sizeof pl - n, &cc);
  c->l.txp = (u8)slot;
  if (srvrun_close_send(cfg, c, wired_span_of(pl, n))) {
    srvrun_log_close(
        "conn closed: its last path is abandoned", wired_span_of(0, 0));
  }
  srvrun_mp_retire_path(c, slot);
}

int srvrun_mp_held(const srvrun_conn* c) {
  return c->mp.n > 1 && c->mp.slot[c->l.txp].st != MPATH_OPEN;
}

/* RFC 10069 3.4: the only open path goes while the client opens another one, as
 * when it leaves a network. PATH_ABANDON is the last packet on it; everything
 * else waits for the validation (srvrun_mp_held), which ends the connection if
 * it fails (srvrun_mp_check_validation). */
static void srvrun_mp_hand_over(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err) {
  u8  pl[24];
  usz n    = srvrun_mp_abandon_put(c, slot, err, wired_mspan_of(pl, sizeof pl));
  c->l.txp = (u8)slot;
  srvrun_send_kept(cfg, c, pl, n, "PATH_ABANDON sent, path pending\n");
  srvrun_mp_retire_path(c, slot);
  srvrun_mp_tx_default(c, 0);
}

static void srvrun_mp_give_up_only(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err) {
  if (srvrun_mp_other(c, slot, MPATH_VALIDATING) < 0) {
    srvrun_mp_last(cfg, c, slot, err);
    return;
  }
  srvrun_mp_hand_over(cfg, c, slot, err);
}

static void srvrun_mp_give_up(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 err) {
  if (srvrun_mp_other_open(c, slot) < 0) {
    srvrun_mp_give_up_only(cfg, c, slot, err);
    return;
  }
  srvrun_mp_abandon(cfg, c, slot, err);
}

/* The client's PATH_ABANDON for slot's path waits for its answer, which a
 * client that closed the connection does not get (RFC 9000 10.2.2). */
static int srvrun_mp_asked(const srvrun_conn* c, int slot) {
  return c->mp.slot[slot].abandon_rx && c->mp.slot[slot].st != MPATH_RETAINED &&
         !c->l.peer_closed;
}

void srvrun_mp_take_abandons(const srvrun_cfg* cfg, srvrun_conn* c) {
  for (int i = 0; i < c->mp.n; i++) {
    if (srvrun_mp_asked(c, i)) {
      srvrun_mp_give_up(cfg, c, i, ERR_NO_ERROR);
    }
  }
}

/* RFC 10069 5.9: with another path open, one that stays silent for as long as
 * the idle time is given up. Without an RTT sample its budget alone would take
 * half an hour. */
int srvrun_mp_silent(const srvrun_conn* c, int slot) {
  return srvrun_mp_other_open(c, slot) >= 0 &&
         srvrun_pto_deadline_ms(c, slot, c->l.path[slot].pto_count + 1) >=
             srvrun_idle_ms(c);
}

int srvrun_mp_spent(const srvrun_cfg* cfg, srvrun_conn* c, int slot) {
  if (!c->l.mp_on) {
    return 0;
  }
  srvrun_mp_give_up(cfg, c, slot, SRVRUN_MP_POOR);
  return 1;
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
    srvrun_mp_give_up(cfg, c, c->l.txp, SRVRUN_MP_POOR);
  }
}
