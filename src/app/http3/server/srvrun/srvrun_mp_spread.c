#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/varint/varint.h"
#include "transport/packet/frame/frame/mpfr.h"

/* Sends stream data and DATAGRAMs on the paths srvrun_mp_pick names. */

/* Drop the kept status frames of type for slot's path, whatever their sequence
 * number. */
static void srvrun_mp_status_forget(srvrun_conn* c, int slot, u64 type) {
  mpfr_pair f = {type, {c->mp.slot[slot].id, 0}};
  u8        pl[24];
  usz       n = mpfr_pair_encode(pl, sizeof pl, &f);
  srvrun_rst_forget(c, pl, n - varint_len(0));
}

/* RFC 10069 4.3: only the newest status of a path is sent again. */
static void srvrun_mp_send_status(
    const srvrun_cfg* cfg, srvrun_conn* c, int slot, int backup) {
  mpfr_pair f = {
      backup ? MPFR_PATH_STATUS_BACKUP : MPFR_PATH_STATUS_AVAILABLE,
      {c->mp.slot[slot].id, mpath_local_status(&c->mp, slot, backup)}};
  u8  pl[24];
  usz n = mpfr_pair_encode(pl, sizeof pl, &f);
  srvrun_mp_status_forget(c, slot, MPFR_PATH_STATUS_BACKUP);
  srvrun_mp_status_forget(c, slot, MPFR_PATH_STATUS_AVAILABLE);
  srvrun_send_kept(cfg, c, pl, n, "path status sent\n");
}

/* The data moves to slot, and the client is asked to send there, too (RFC
 * 10069 3.3). */
static void srvrun_mp_move(const srvrun_cfg* cfg, srvrun_conn* c, int slot) {
  if (c->mp.slot[c->mp_data].st == MPATH_OPEN) {
    srvrun_mp_send_status(cfg, c, c->mp_data, 1);
  }
  srvrun_mp_send_status(cfg, c, slot, 0);
  c->mp_data = (u8)slot;
}

/* The path in use changed, for one that answers. */
static int srvrun_mp_moved(const srvrun_conn* c, int slot) {
  return slot != c->mp_data && !c->pth[slot].skipped;
}

static void srvrun_mp_follow(const srvrun_cfg* cfg, srvrun_conn* c) {
  int slot = srvrun_mp_pick(c, 0);
  if (c->mp_failover && srvrun_mp_moved(c, slot)) {
    srvrun_mp_move(cfg, c, slot);
  }
}

/* One round of the streams on slot; 0 if its window and pacer allow none. */
static int srvrun_mp_pump_one(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  int sent;
  c->l.txp = (u8)slot;
  srvrun_pace_refill(ctx, c);
  sent = srvrun_pump_opportunity(ctx, c);
  if (!sent) {
    srvrun_note_app_limited(ctx, (int)(c - ctx->st->conns));
  }
  return sent;
}

void srvrun_mp_pump(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  u8  txp   = c->l.txp;
  u32 tried = 0;
  srvrun_mp_follow(ctx->cfg, c);
  for (int i = srvrun_mp_pick(c, 0); i >= 0; i = srvrun_mp_pick(c, tried)) {
    tried |= (u32)!srvrun_mp_pump_one(ctx, c, i) << i;
  }
  srvrun_note_stream_wait(ctx, c); /* on the last one, with the others full */
  c->l.txp = txp;
}

/* srvrun_dg_refill_held for slot. */
static int srvrun_mp_dg_held(srvrun_conn* c, int slot, usz len, u64 now_ms) {
  u8  txp  = c->l.txp;
  int held = 0;
  c->l.txp = (u8)slot;
  held     = srvrun_dg_refill_held(c, len, now_ms);
  c->l.txp = txp;
  return held;
}

int srvrun_mp_dg_slot(srvrun_conn* c, usz len, u64 now_ms) {
  int i     = srvrun_mp_data_slot(c);
  u32 tried = 0;
  while (i >= 0 && srvrun_mp_dg_held(c, i, len, now_ms)) {
    tried |= 1u << i;
    i = srvrun_mp_pick(c, tried);
  }
  return i;
}

/* The earlier of two times; 0 = none, which wraps to the latest. */
static u64 srvrun_mp_sooner(u64 a, u64 b) { return a - 1 < b - 1 ? a : b; }

u64 srvrun_mp_dg_at_ms(const srvrun_conn* c, usz len) {
  u64 at    = 0;
  u32 tried = 0;
  for (int i = srvrun_mp_data_slot(c); i >= 0; i = srvrun_mp_pick(c, tried)) {
    at = srvrun_mp_sooner(srvrun_pace_dg_at_ms(c, i, len), at);
    tried |= 1u << i;
  }
  return at;
}

/* Stream data may leave on slot. */
static int srvrun_mp_carries(const srvrun_conn* c, int slot) {
  u32 tried = 0;
  int i     = srvrun_mp_data_slot(c);
  while (i >= 0 && i != slot) {
    tried |= 1u << i;
    i = srvrun_mp_pick(c, tried);
  }
  return i == slot;
}

int srvrun_mp_stream_ready(srvrun_conn* c, int slot) {
  u8  txp   = c->l.txp;
  int ready = 0;
  if (srvrun_mp_carries(c, slot)) {
    c->l.txp = (u8)slot;
    ready    = srvrun_stream_ready(c);
    c->l.txp = txp;
  }
  return ready;
}
