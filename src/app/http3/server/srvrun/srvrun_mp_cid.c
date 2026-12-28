#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/packet/frame/frame/mpfr.h"

/* A PATH_NEW_CONNECTION_ID of ours: type 4, two varints of up to 8, Retire
 * Prior To 0 and the length 1 each, ID 20, token 16: 58. Two for every slot fit
 * the smallest datagram a path carries. */
#define SRVRUN_MP_ID_FRAME 64
#define SRVRUN_MP_IDS_PL (2 * WIRED_PATH_SLOTS * SRVRUN_MP_ID_FRAME)

/* --- RFC 10069 3.2.1: connection IDs for every path the client may open ---
 *
 * A path needs an ID from both sides before its first packet, so each path ID
 * both limits permit gets its two at once: when the extension takes effect,
 * and when a limit rises. */

/* The path of slot i can still be used. */
static int srvrun_mp_usable(const mpath_slot* s) {
  return s->st != MPATH_FREE && s->st != MPATH_RETAINED;
}

/* Slot i lacks an ID, and the client accepts one (RFC 10069 3.2.1). Path ID 0,
 * below the range, has its IDs from the handshake. */
static int srvrun_mp_lacks(const srvrun_conn* c, int i) {
  const mpath_slot* s = &c->mp.slot[i];
  return c->pth[i].mig.next < 2 && srvrun_mp_usable(s) &&
         s->id - (u64)1 < mpath_limit(&c->mp);
}

/* Slot i lacks an ID and comes before slot best (-1 = none yet). */
static int srvrun_mp_next(const srvrun_conn* c, int i, int best) {
  return srvrun_mp_lacks(c, i) &&
         (best < 0 || c->mp.slot[i].id < c->mp.slot[best].id);
}

/* The slot to issue for now: the lowest path ID first, so that there is never
 * a gap (RFC 10069 3.2.1); -1 when nothing is missing. */
static int srvrun_mp_issue_slot(const srvrun_conn* c) {
  int best = -1;
  for (int i = 0; i < c->mp.n; i++) {
    if (srvrun_mp_next(c, i, best)) {
      best = i;
    }
  }
  return best;
}

/* The next frame goes to the end of pl, and is kept on its own: an ACK of the
 * packet is one of each. 0 if there is none. */
static int srvrun_mp_issue_one(
    const srvrun_step_ctx* ctx, srvrun_conn* c, wired_obuf* pl) {
  wired_obuf f = obuf_of(pl->p + pl->len, SRVRUN_MP_ID_FRAME);
  int        i = srvrun_mp_issue_slot(c);
  int        r;
  if (i < 0) {
    return 0;
  }
  r = srvrun_own_make(ctx, c, i, (int)c->pth[i].mig.next, &f);
  srvrun_rst_keep(c, f.p, f.len);
  pl->len += f.len;
  return r;
}

/* The frame can be kept until ACKed; the rest waits for a later step. */
static int srvrun_mp_issue_ok(srvrun_conn* c) {
  return !c->closing && !c->l.peer_closed && srvrun_rst_room(c);
}

static void srvrun_mp_issue_all(
    const srvrun_step_ctx* ctx, srvrun_conn* c, wired_obuf* pl) {
  while (srvrun_mp_issue_ok(c) && srvrun_mp_issue_one(ctx, c, pl)) {
  }
}

/* One packet: the first ones overtake HANDSHAKE_DONE, whose packet number is
 * lower, and three packets ahead of it would declare it lost (RFC 9002
 * 6.1.1). */
void srvrun_mp_issue(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  u8         pl[SRVRUN_MP_IDS_PL], out[SRVRUN_MP_IDS_PL + 64];
  wired_obuf plb = obuf_of(pl, sizeof pl);
  wired_obuf ob  = obuf_of(out, sizeof out);
  srvrun_mp_issue_all(ctx, c, &plb);
  if (srvrun_seal_ctl(c, pl, plb.len, &ob)) {
    srvrun_send(
        ctx->cfg, c, wired_span_of(out, ob.len), "path connection IDs sent\n");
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
