#include "app/http3/server/srvrun/srvrun_impl.h"

/* RFC 10069 5.7: a path that stops answering must not hold up the others.
 * Its probe timer goes on with PINGs, and what is in flight on it leaves on
 * another open path (srvrun_pth.skipped). */

/* The PTOs in a row that make a path skipped. One alone may be a delay. */
#define SRVRUN_MP_SKIP_PTOS 2

/* Lower is better: a path that answers, best one that is not the client's
 * backup (RFC 10069 4.3), then the one with fewer PTOs. */
static u64 srvrun_mp_rank(const srvrun_conn* c, int i) {
  return c->pth[i].skipped ? 2 + (u64)c->l.path[i].pto_count
                           : c->mp.slot[i].peer_backup;
}

/* The better one of slot i and slot best (-1 = none yet). */
static int srvrun_mp_better(const srvrun_conn* c, int i, int best) {
  return best < 0 || srvrun_mp_rank(c, i) < srvrun_mp_rank(c, best) ? i : best;
}

static int srvrun_mp_is_other(const srvrun_conn* c, int i, int slot, u8 st) {
  return i != slot && c->mp.slot[i].st == st;
}

int srvrun_mp_other(const srvrun_conn* c, int slot, u8 st) {
  int best = -1;
  for (int i = 0; i < c->mp.n; i++) {
    if (srvrun_mp_is_other(c, i, slot, st)) {
      best = srvrun_mp_better(c, i, best);
    }
  }
  return best;
}

int srvrun_mp_other_open(const srvrun_conn* c, int slot) {
  return srvrun_mp_other(c, slot, MPATH_OPEN);
}

/* e is kept and was last sent on slot. */
static int srvrun_mp_rst_on(const srvrun_rst* e, int slot) {
  return e->pln && pnkey_on(e->pn, slot);
}

void srvrun_mp_rst_move(srvrun_conn* c, int slot, u64 now_ms) {
  for (usz i = 0; i < SRVRUN_RST_RETX; i++) {
    if (srvrun_mp_rst_on(&c->rst[i], slot)) {
      c->rst[i].tries  = SRVRUN_PTO_MAX;
      c->rst[i].due_ms = now_ms;
    }
  }
}

void srvrun_mp_note_pto(srvrun_conn* c, int slot, u64 now_ms) {
  u8 was               = c->pth[slot].skipped;
  c->pth[slot].skipped = c->l.path[slot].pto_count >= SRVRUN_MP_SKIP_PTOS &&
                         srvrun_mp_other_open(c, slot) >= 0;
  if (c->pth[slot].skipped > was) {
    srvrun_mp_rst_move(c, slot, now_ms);
  }
}

void srvrun_mp_note_ack(srvrun_conn* c, int slot) {
  c->l.path[slot].pto_count = 0;
  /* one that was given up is not used again */
  c->pth[slot].skipped = c->mp.slot[slot].st == MPATH_RETAINED;
}

static void srvrun_mp_each_resp(
    srvrun_conn* c, int slot, void (*f)(srvrun_conn*, int, wired_sendsess*)) {
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    if (c->resp[i].in_use) {
      f(c, slot, &c->resp[i].sess);
    }
  }
}

void srvrun_mp_each_sess(
    srvrun_conn* c, int slot, void (*f)(srvrun_conn*, int, wired_sendsess*)) {
  srvrun_mp_each_resp(c, slot, f);
  for (usz i = 0; i < SRVRUN_WT_SEND_SLOTS; i++) {
    if (c->wtsend[i].in_use) {
      f(c, slot, &c->wtsend[i].sess);
    }
  }
}

/* What is in flight on slot has to leave on the current path instead. */
static int srvrun_mp_moves(const srvrun_conn* c, int slot) {
  return c->pth[slot].skipped && slot != c->l.txp;
}

static void srvrun_mp_requeue_all(srvrun_conn* c) {
  for (int i = 0; i < c->mp.n; i++) {
    if (srvrun_mp_moves(c, i)) {
      srvrun_mp_each_sess(c, i, srvrun_mp_away);
    }
  }
}

/* Without a second path there is nowhere to go: the usual case, asked in
 * every pump pass. */
void srvrun_mp_requeue_skipped(srvrun_conn* c) {
  if (c->mp.n > 1) {
    srvrun_mp_requeue_all(c);
  }
}

/* RFC 10069 5.6: a slice first sent on one path may be sent again on another,
 * so with several paths it has to fit every open one. */
usz srvrun_mp_chunk(const srvrun_conn* c) {
  usz m = srvrun_path_mps(&c->pth[c->l.txp]);
  for (int i = 0; i < c->mp.n; i++) {
    if (c->mp.slot[i].st == MPATH_OPEN) {
      m = u64_min(m, srvrun_path_mps(&c->pth[i]));
    }
  }
  return m;
}
