#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/conn/lifecycle/conntable/conntable.h"

/* RFC 10069 3.4: what is left of an abandoned path goes three PTOs later, and
 * its slot gets the next path ID (4.6). */

static void srvrun_mp_forget_sess(srvrun_conn* c, int slot, wired_sendsess* s) {
  (void)c;
  (void)wired_sendsess_forget(s, slot);
}

/* A frame kept on slot names no packet from now on, and is due. */
static void srvrun_mp_forget_rst(srvrun_conn* c, int slot, u64 now_ms) {
  srvrun_mp_rst_move(c, slot, now_ms);
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    if (pnkey_on(c->rst[i].pn, slot)) {
      c->rst[i].pn = PNKEY_LOST;
    }
  }
}

/* The server's IDs for slot's path route no more. */
static void srvrun_mp_unroute(
    const srvrun_step_ctx* ctx, const srvrun_conn* c, int slot) {
  for (int k = 0; k < 2; k++) {
    (void)conntable_put_path_cid(
        ctx->st->table, WIRED_CONNTABLE_CAP, (int)(c - ctx->st->conns), slot, k,
        wired_span_of(0, 0));
  }
  conntable_reindex(ctx->st->table, WIRED_CONNTABLE_CAP);
}

/* Remember the IDs of slot's path, which the client did not abandon yet: a
 * stateless reset for one would end the connection there (RFC 10069 3.4.2). 0
 * if there is no room. */
static int srvrun_mp_bury(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  const conntable* t = &ctx->st->table[c - ctx->st->conns];
  mpath_dead*      d = mpath_bury(&c->mp, slot);
  if (!d) {
    return 0;
  }
  bytes_memcpy(d->cid, t->cid[1 + 2 * slot], sizeof d->cid);
  bytes_memcpy(d->cid_len, &t->cid_len[1 + 2 * slot], sizeof d->cid_len);
  return 1;
}

/* RFC 10069 3.4.3: what is still in flight on slot is lost. Nothing names a
 * packet of the path any more: the next one's numbers start at 0 again. */
static void srvrun_mp_free(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  srvrun_mp_each_sess(c, slot, srvrun_mp_forget_sess);
  srvrun_mp_forget_rst(c, slot, ctx->now_ms);
  srvrun_mp_unroute(ctx, c, slot);
  srvloop_path_reset(&c->l, &c->s, slot);
  bytes_memset(&c->pth[slot], 0, sizeof c->pth[slot]);
  mpath_free(&c->mp, slot);
}

static int srvrun_mp_free_due(
    const srvrun_step_ctx* ctx, const srvrun_conn* c, int slot) {
  const mpath_slot* s = &c->mp.slot[slot];
  return s->st == MPATH_RETAINED && ctx->now_ms >= s->free_at_ms;
}

/* The client leaves too many paths unanswered (RFC 10069 3.4). */
static void srvrun_mp_free_refuse(const srvrun_cfg* cfg, srvrun_conn* c) {
  static const u8 reason[] = "abandoned paths unanswered";
  srvrun_send_transport_close(
      cfg, c, ERR_NO_ERROR, wired_span_of(reason, sizeof reason - 1));
}

static void srvrun_mp_free_one(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  if (!c->mp.slot[slot].abandon_rx && !srvrun_mp_bury(ctx, c, slot)) {
    srvrun_mp_free_refuse(ctx->cfg, c);
    return;
  }
  srvrun_mp_free(ctx, c, slot);
}

/* The next path ID must wait: for room to remember the path if it goes
 * unanswered, or for room to repeat the frame. */
static int srvrun_mp_renew_waits(srvrun_conn* c) {
  return !mpath_dead_room(&c->mp) || !srvrun_rst_room(c);
}

/* The next path ID gets a free slot; 0 without one, or if it must wait. */
static int srvrun_mp_renew(srvrun_conn* c) {
  if (srvrun_mp_renew_waits(c) || !mpath_raise(&c->mp)) {
    return 0;
  }
  c->l.path[mpath_find(&c->mp, c->mp.local_max)].path_id = (u32)c->mp.local_max;
  return 1;
}

/* RFC 10069 4.6, 3.2.1: the client learns the new limit and gets IDs. */
static void srvrun_mp_refill(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  int more = 0;
  while (srvrun_mp_renew(c)) {
    more = 1;
  }
  if (more) {
    srvrun_mp_send_max(ctx->cfg, c);
    srvrun_mp_issue(ctx, c);
  }
}

static void srvrun_mp_tick_all(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  for (int i = 0; i < c->mp.n; i++) {
    if (srvrun_mp_free_due(ctx, c, i)) {
      srvrun_mp_free_one(ctx, c, i);
    }
  }
  mpath_dead_expire(&c->mp, ctx->now_ms);
  srvrun_mp_refill(ctx, c);
}

void srvrun_mp_tick(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  if (c->mp.n > 1) {
    srvrun_mp_tick_all(ctx, c);
  }
}

/* Slot's path is about to be freed, or the client waits for an ACK of what it
 * sent on a path that is not in use. */
static int srvrun_mp_slot_waiting(const srvrun_conn* c, int slot) {
  return c->mp.slot[slot].st == MPATH_RETAINED ||
         c->l.path[slot].app_ack_policy.pending;
}

static int srvrun_mp_any_waiting(const srvrun_conn* c) {
  int hit = mpath_dead_timed(&c->mp);
  for (int i = 0; i < c->mp.n; i++) {
    hit |= srvrun_mp_slot_waiting(c, i);
  }
  return hit;
}

int srvrun_mp_waiting(const srvrun_conn* c) {
  return c->up && c->mp.n > 1 && srvrun_mp_any_waiting(c);
}

int srvrun_mp_dead_hit(const srvrun_step_ctx* ctx, wired_span dcid) {
  int hit = 0;
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    hit |=
        ctx->st->table[i].live && mpath_dead_has(&ctx->st->conns[i].mp, dcid);
  }
  return hit;
}
