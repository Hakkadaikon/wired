#include "app/http3/server/srvrun/srvrun_gen.h"
#include "app/http3/server/srvrun/srvrun_impl.h"

static void srvrun_dgring_stamp(srvrun_dgring_entry* e, u64 now_ms);
static int  srvrun_dgring_late(
    srvrun_state* st, const srvrun_dgring_entry* e, u64 now_ms);
static int srvrun_dgring_for(
    srvrun_state* st, const srvrun_dgring_entry* e, int slot);
static srvrun_dgring_entry* srvrun_dgring_front(
    const srvrun_step_ctx* ctx, int slot);

/* How long DATAGRAMs may leave the streams no slice. A slice they wait for
 * costs them its own bytes and the window left empty while its room opens:
 * each 800 ms a few percent of a 400 kbit/s path, each 200 ms more than
 * voice that only just fits that path has to spare, so that its queue grows
 * without end. Such voice leaves the streams a gap within 750 ms by itself.
 * shortcut: with a window of about 3000 bytes at 40-75 % load the wait makes
 * voice late by over 300 ms more often (11 of 33 simulated paths, 5 without
 * it), and a retransmitted slice restarts the 800 ms, so under loss new
 * stream data can wait longer; upgrade if either shows on a real path. */
#define SRVRUN_STREAM_WAIT_MS 800

/* How long a ring datagram may wait behind its own connection's streams
 * (RFC 9221 5.1 leaves the order to the app; liveness bounds it): two
 * smoothed RTTs, so stream priority keeps a round trip or two of
 * precedence, floored at SRVRUN_PTO_MS, the poll tick -- the longest gap
 * between two send passes, so a shorter bound could not be honored. */
u64 srvrun_dgring_wait_ms(const srvrun_conn* c) {
  return u64_max(2 * c->pth[c->l.txp].srtt_ms, SRVRUN_PTO_MS);
}

/* Stamp e the first time a send pass finds it at its connection's front. */
static void srvrun_dgring_stamp(srvrun_dgring_entry* e, u64 now_ms) {
  if (!e->seen_ms) {
    e->seen_ms = now_ms;
  }
}

/* 1 when e has waited past its connection's srvrun_dgring_wait_ms. */
static int srvrun_dgring_late(
    srvrun_state* st, const srvrun_dgring_entry* e, u64 now_ms) {
  return now_ms >= e->seen_ms + srvrun_dgring_wait_ms(&st->conns[e->conn_slot]);
}

/* 1 iff e is queued for the connection now on slot -- an entry of a client
 * that left the slot (dropped at the next drain) holds nobody back. */
static int srvrun_dgring_for(
    srvrun_state* st, const srvrun_dgring_entry* e, int slot) {
  return e->conn_slot == slot &&
         srvrun_conn_gen_live(
             st->conns[slot].up, st->conns[slot].gen, e->conn_gen);
}

/* slot's oldest live entry, 0 if it has none. */
static srvrun_dgring_entry* srvrun_dgring_front(
    const srvrun_step_ctx* ctx, int slot) {
  wired_srvrun_env* env = ctx->cfg->env;
  for (usz i = 0; i < env->dgring_n; i++) {
    srvrun_dgring_entry* e = srvrun_dgring_at(env, i);
    if (srvrun_dgring_for(ctx->st, e, slot)) {
      return e;
    }
  }
  return 0;
}

/* Only slot's oldest live entry is stamped and checked: each datagram's wait
 * starts when it reaches the front of its connection's queue, so the
 * streams get a full wait between two overdue datagrams even when the ring
 * stays full. What keeps a datagram flood from starving the streams is
 * srvrun_pace_charge_dg in the pacer and srvrun_note_stream_wait in the
 * window. */
int srvrun_dgring_overdue(const srvrun_step_ctx* ctx, int slot) {
  srvrun_dgring_entry* e = srvrun_dgring_front(ctx, slot);
  if (!e) {
    return 0;
  }
  srvrun_dgring_stamp(e, ctx->now_ms);
  return !ctx->st->conns[slot].stream_late &&
         srvrun_dgring_late(ctx->st, e, ctx->now_ms);
}

int srvrun_dgring_holds(const srvrun_step_ctx* ctx, int slot) {
  const srvrun_dgring_entry* e = srvrun_dgring_front(ctx, slot);
  return e && srvrun_dg_refill_held(
                  &ctx->st->conns[slot], e->len, srvrun_step_us(ctx));
}

/* The window is closed to a slice, or has been and now the pacer is. With
 * both open the pass left nothing that could go, so a stream that cannot be
 * sent never holds the DATAGRAMs. */
static int srvrun_window_kept(
    const srvrun_step_ctx* ctx, const srvrun_conn* c) {
  return !srvrun_cwnd_has_room(c) ||
         (c->stream_wait_ms && !srvrun_pace_ok(ctx, c));
}

static int srvrun_stream_kept_back(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  return srvrun_window_kept(ctx, c) && srvrun_stream_waits(c);
}

void srvrun_stream_served(srvrun_conn* c) {
  c->stream_wait_ms = 0;
  c->stream_late    = 0;
}

/* RFC 9221 5.1: the streams' side of srvrun_dgring_overdue. After
 * SRVRUN_STREAM_WAIT_MS without a slice, and no sooner than a DATAGRAM would
 * wait behind them, the DATAGRAMs wait until one has gone. */
void srvrun_note_stream_wait(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  if (!srvrun_stream_kept_back(ctx, c)) {
    srvrun_stream_served(c);
    return;
  }
  if (!c->stream_wait_ms) {
    c->stream_wait_ms = ctx->now_ms;
  }
  c->stream_late = ctx->now_ms - c->stream_wait_ms >=
                   u64_max(srvrun_dgring_wait_ms(c), SRVRUN_STREAM_WAIT_MS);
}
