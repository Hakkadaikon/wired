#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/packet/frame/frame/mpfr.h"

static void srvrun_send_retire(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 seq);
static void srvrun_path_keys(
    const srvrun_cfg*  cfg,
    const srvrun_conn* c,
    pathsel_key        t[3 + PATHSEL_SLOTS]);
static int srvrun_path_live(const srvrun_conn* c);

/* RFC 9000 19.16; with multipath RFC 10069 4.5's frame, for path ID 0 too. */
static usz srvrun_retire_encode(
    const srvrun_conn* c, int slot, u64 seq, wired_mspan out) {
  mpfr_pair f = {MPFR_PATH_RETIRE_CONNECTION_ID, {c->mp.slot[slot].id, seq}};
  return c->l.mp_on ? mpfr_pair_encode(out.p, out.n, &f)
                    : retire_cid_encode(out.p, out.n, seq);
}

/* Seal the retirement of the peer's ID seq of slot's path as its own 1-RTT
 * packet, kept for resending until ACKed (RFC 9000 13.3), and send it on the
 * send path. */
static void srvrun_send_retire(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, u64 seq) {
  u8 pl[24];
  srvrun_send_kept(
      cfg, c, pl,
      srvrun_retire_encode(c, slot, seq, wired_mspan_of(pl, sizeof pl)),
      "RETIRE_CONNECTION_ID sent\n");
}

/* The paths whose peer IDs stay: send, last validated, target, slots. */
static void srvrun_path_keys(
    const srvrun_cfg*  cfg,
    const srvrun_conn* c,
    pathsel_key        t[3 + PATHSEL_SLOTS]) {
  const pathsel* p = &c->pth[c->l.txp].path;
  t[0]             = srvrun_send_key(cfg, c);
  t[1]             = p->last_valid;
  t[2]             = srvrun_target_key(cfg, c);
  for (usz i = 0; i < PATHSEL_SLOTS; i++) {
    t[3 + i] = p->slot[i].in_use ? p->slot[i].key : t[0];
  }
}

static void srvrun_retire_owed(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot) {
  u64 seq;
  while (srvrun_rst_room(c) && peercid_take_retire(&c->pth[slot].pcid, &seq)) {
    srvrun_send_retire(cfg, c, slot, seq);
  }
}

/* RFC 9000 5.1.2: the peer IDs of the send path no tracked address uses are
 * to be retired. */
void srvrun_path_sweep(const srvrun_cfg* cfg, srvrun_conn* c) {
  pathsel_key t[3 + PATHSEL_SLOTS];
  srvrun_path_keys(cfg, c, t);
  peercid_sweep(&c->pth[c->l.txp].pcid, t, 3 + PATHSEL_SLOTS);
}

/* RFC 9000 5.1.2: retire the peer IDs nothing uses (srvrun_path_sweep), and
 * those of any path the peer asked to retire: also of one not in use yet. Each
 * RETIRE_CONNECTION_ID is resent until ACKed; one is taken off the queue (at
 * most PEERCID_RETIRE, twice the advertised active_connection_id_limit) only
 * while a resend entry is free, which bounds the retirements awaiting
 * acknowledgment. */
void srvrun_path_retire(const srvrun_cfg* cfg, srvrun_conn* c) {
  for (int i = 0; i < c->mp.n; i++) {
    srvrun_retire_owed(cfg, c, i);
  }
}

static int srvrun_path_live(const srvrun_conn* c) {
  return c->up && !c->closing;
}

/* The timers of the path in l.txp: abandon (8.2.4), resend (9.4), and the peer
 * IDs it needs no more. */
static void srvrun_path_tick_one(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  const pathsel* p = &c->pth[c->l.txp].path;
  if (!p->seeded) {
    return;
  }
  /* no challenge outstanding: nothing to abandon or resend, so the PTO
   * both timers are measured against is not even computed */
  if (pathsel_probing(p)) {
    srvrun_path_expire(ctx->cfg, c, ctx->now_ms);
    srvrun_path_resend(ctx->cfg, c, ctx->now_ms);
  }
  srvrun_path_sweep(ctx->cfg, c);
  srvrun_mp_check_validation(ctx->cfg, c);
}

void srvrun_path_tick(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  if (!srvrun_path_live(c)) {
    return;
  }
  for (int i = srvrun_pth_next(c, 0); i < c->mp.n;
       i     = srvrun_pth_next(c, i + 1)) {
    c->l.txp = (u8)i;
    srvrun_path_tick_one(ctx, c);
  }
  srvrun_mp_tx_default(c, 0);
  srvrun_path_retire(ctx->cfg, c);
  srvrun_own_replace_all(ctx, c);
  srvrun_mp_tick(ctx, c);
}

/* Keep the first connection ID error of the step (srvrun_close_on_cid). */
void srvrun_path_note_err(srvrun_conn* c, int err) {
  c->cid_err = c->cid_err ? c->cid_err : (u8)err;
}

/* The path in l.txp takes a fresh ID if its own was retired. */
static void srvrun_path_renew(const srvrun_cfg* cfg, srvrun_conn* c) {
  pathsel_key s = srvrun_send_key(cfg, c);
  if (c->pth[c->l.txp].path.seeded) {
    srvrun_path_move(cfg, c, &s);
  }
}

/* RFC 9000 5.1/19.15: the step has added its NEW_CONNECTION_ID frames to the
 * pools (a violation closes at the step's end, srvrun_close_on_cid); each
 * path in use takes one if it has to. */
void srvrun_path_take_cids(const srvrun_cfg* cfg, srvrun_conn* c) {
  u8 txp = c->l.txp;
  srvrun_path_note_err(c, c->l.ncid_err);
  for (int i = srvrun_pth_next(c, 0); i < c->mp.n;
       i     = srvrun_pth_next(c, i + 1)) {
    c->l.txp = (u8)i;
    srvrun_path_renew(cfg, c);
  }
  c->l.txp = txp;
}

/* dg leads with a short header long enough to hold a server ID. */
int srvrun_dcid_room(const srvrun_conn* c, wired_mspan dg) {
  return srvrun_short_header(dg) && dg.n > (usz)c->s.sdrv.iscid_len;
}

/* RFC 9000 9.5: dg carries the same server ID as the client's last packet. */
int srvrun_dcid_kept(const srvrun_conn* c, wired_mspan dg) {
  if (!srvrun_dcid_room(c, dg)) {
    return 0;
  }
  return ct_diffn(dg.p + 1, c->pth[c->l.rxp].rx_dcid, c->s.sdrv.iscid_len) == 0;
}
