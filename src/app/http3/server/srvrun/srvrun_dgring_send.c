#include "app/http3/server/srvrun/srvrun_gen.h"
#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_dgring_ready(
    srvrun_state* st, const srvrun_dgring_entry* e, u64 now_us);
static int srvrun_dgring_beats(
    wired_srvrun_env* env, srvrun_state* st, usz i, usz best, u64 now_us);
static usz srvrun_dgring_best(
    wired_srvrun_env* env, srvrun_state* st, u64 now_us);
static int srvrun_dgring_open(wired_srvrun_env* env, usz i, usz best);
static usz srvrun_dgring_used(const srvrun_dgring_entry* e);
static int srvrun_dgring_live(
    const srvrun_conn* c, const srvrun_dgring_entry* e);
static int srvrun_dgring_take(
    const srvrun_cfg* cfg, srvrun_state* st, usz i, u64 now_us);
static int srvrun_dgring_send_one(
    const srvrun_cfg*          cfg,
    srvrun_state*              st,
    const srvrun_dgring_entry* e,
    u64                        now_us);

/* 1 iff e's target connection is still the one it was queued for. */
static int srvrun_dgring_live(
    const srvrun_conn* c, const srvrun_dgring_entry* e) {
  return srvrun_conn_gen_live(c->up, c->gen, e->conn_gen);
}

/* Seal and send one ring entry to its target connection; a connection gone
 * down since queue time -- or replaced by another client on the same slot --
 * is skipped, and a frame the peer's advertised
 * max_datagram_frame_size rejects is dropped (RFC 9221 1: DATAGRAM delivery
 * is best-effort by design, so no retry/retention). 0 (the entry stays
 * queued) while the congestion window has no room for it (RFC 9221 5.4):
 * a burst would otherwise lose every entry past the window -- or while
 * the connection's pacer is empty (RFC 9002 7.7); the sent packet is
 * charged to that pacer, without the ACK it may carry: an ACK is not paced,
 * and srvrun_dg_need did not wait for its bytes. */
static int srvrun_dgring_send_one(
    const srvrun_cfg*          cfg,
    srvrun_state*              st,
    const srvrun_dgring_entry* e,
    u64                        now_us) {
  u8           out[1500];
  wired_obuf   ob = obuf_of(out, sizeof out);
  srvrun_conn* c  = &st->conns[e->conn_slot];
  u8           txp;
  int          slot;
  if (!srvrun_dgring_live(c, e)) {
    return 1;
  }
  slot = srvrun_mp_dg_slot(c, e->len, now_us);
  if (slot < 0) {
    return 0;
  }
  txp      = c->l.txp;
  c->l.txp = (u8)slot;
  srvrun_send_datagram_now(cfg, c, wired_span_of(e->buf, e->len), &ob);
  srvrun_pace_charge_dg(c, u64_min(ob.len, e->len + SRVRUN_DG_PKT_OVERHEAD));
  c->l.txp = txp;
  return 1;
}

/* Queued entry i (0 = the ring head). */
srvrun_dgring_entry* srvrun_dgring_at(wired_srvrun_env* env, usz i) {
  return &env->dgring[(env->dgring_head + i) % SRVRUN_DGRING_CAP];
}

u64 srvrun_dgring_at_us(wired_srvrun_env* env, const srvrun_state* st, usz i) {
  const srvrun_dgring_entry* e = srvrun_dgring_at(env, i);
  const srvrun_conn*         c = &st->conns[e->conn_slot];
  return srvrun_dgring_live(c, e) ? srvrun_mp_dg_at_us(c, e->len) : 0;
}

/* 1 when e can leave now: its connection is gone
 * (srvrun_dgring_send_one just drops it) or neither its window nor its
 * pacer holds it. */
static int srvrun_dgring_ready(
    srvrun_state* st, const srvrun_dgring_entry* e, u64 now_us) {
  srvrun_conn* c = &st->conns[e->conn_slot];
  return !srvrun_dgring_live(c, e) || srvrun_mp_dg_slot(c, e->len, now_us) >= 0;
}

/* RFC 9221 5.1: entry i, sendable now, outranks the best so far
 * (dgring_n = none yet); an equal urgency keeps the older one. */
static int srvrun_dgring_beats(
    wired_srvrun_env* env, srvrun_state* st, usz i, usz best, u64 now_us) {
  const srvrun_dgring_entry* e = srvrun_dgring_at(env, i);
  return srvrun_dgring_ready(st, e, now_us) &&
         (best == env->dgring_n ||
          dgpriority_higher(e->urgency, srvrun_dgring_at(env, best)->urgency));
}

/* The search for the best entry goes on: entry i exists and the best so
 * far can still be outranked. An entry of urgency 0 cannot (RFC 9218 4.1:
 * 0 is the most urgent, and an equal urgency keeps the older one), so the
 * walk ends at the first sendable one -- every entry, when a hub relays
 * all of its DATAGRAMs at one urgency. */
static int srvrun_dgring_open(wired_srvrun_env* env, usz i, usz best) {
  return i < env->dgring_n &&
         (best == env->dgring_n || srvrun_dgring_at(env, best)->urgency != 0);
}

/* The most urgent sendable entry, oldest within its urgency -- a held
 * connection's entries are passed over, so they never block another
 * connection's; dgring_n when none can go now. */
static usz srvrun_dgring_best(
    wired_srvrun_env* env, srvrun_state* st, u64 now_us) {
  usz best = env->dgring_n;
  for (usz i = 0; srvrun_dgring_open(env, i, best); i++) {
    if (srvrun_dgring_beats(env, st, i, best, now_us)) {
      best = i;
    }
  }
  return best;
}

/* Bytes of e in use: the header fields and the first len bytes of buf. */
static usz srvrun_dgring_used(const srvrun_dgring_entry* e) {
  return (usz)(e->buf - (const u8*)e) + e->len;
}

/* Free entry i at once: the i older entries shift one slot toward it and
 * the head advances, so call order holds and a held entry anywhere -- the
 * head included -- never keeps a sent entry's slot from the next push. */
void srvrun_dgring_remove(wired_srvrun_env* env, usz i) {
  for (; i > 0; i--) {
    const srvrun_dgring_entry* src = srvrun_dgring_at(env, i - 1);
    bytes_memcpy(srvrun_dgring_at(env, i), src, srvrun_dgring_used(src));
  }
  env->dgring_head = (env->dgring_head + 1) % SRVRUN_DGRING_CAP;
  env->dgring_n--;
}

/* Send ring entry i unless its connection's window or pacer holds it. */
static int srvrun_dgring_take(
    const srvrun_cfg* cfg, srvrun_state* st, usz i, u64 now_us) {
  if (!srvrun_dgring_send_one(cfg, st, srvrun_dgring_at(cfg->env, i), now_us)) {
    return 0;
  }
  srvrun_dgring_remove(cfg->env, i);
  return 1;
}

int srvrun_dgring_send_best(
    const srvrun_cfg* cfg, srvrun_state* st, u64 now_us) {
  wired_srvrun_env* env = cfg->env;
  usz               i   = srvrun_dgring_best(env, st, now_us);
  if (i == env->dgring_n) {
    return 0;
  }
  return srvrun_dgring_take(cfg, st, i, now_us);
}
