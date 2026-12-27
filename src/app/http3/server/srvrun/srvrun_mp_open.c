#include "app/http3/server/srvrun/srvrun_impl.h"

/* The client opens a path by using its path ID (RFC 10069 3.1): its address is
 * validated before anything else is sent there (RFC 9000 8.2). */

/* Path validations at a time; each takes a client that need not be there
 * (RFC 10069 7.2). */
#define SRVRUN_MP_VALIDATING_MAX 2

/* The arrival path is not in use, and this packet does not end it. */
static int srvrun_mp_unused(const srvrun_conn* c) {
  const mpath_slot* s = &c->mp.slot[c->l.rxp];
  return s->st == MPATH_IDLE && !s->abandon_rx;
}

/* A packet the client numbered opened on a path that was not in use. */
static int srvrun_mp_opens(const srvrun_conn* c, const srvrun_rxmark* mark) {
  return srvrun_mp_unused(c) && srvrun_rx_app_adv(mark, &c->l) &&
         !c->l.peer_closed;
}

static int srvrun_mp_valid_on(
    const srvrun_conn* c, int i, const pathsel_key* k) {
  return c->mp.slot[i].st == MPATH_OPEN &&
         pathsel_key_eq(&c->pth[i].path.last_valid, k);
}

/* RFC 10069 3.1: k is validated already, for another path. */
static int srvrun_mp_known(const srvrun_conn* c, const pathsel_key* k) {
  int i = 0;
  while (i < c->mp.n && !srvrun_mp_valid_on(c, i, k)) {
    i++;
  }
  return i < c->mp.n;
}

/* An address that is validated already takes no validation. */
static int srvrun_mp_crowded(const srvrun_conn* c, int known) {
  return !known &&
         mpath_count(&c->mp, MPATH_VALIDATING) >= SRVRUN_MP_VALIDATING_MAX;
}

/* The path of the send path's slot starts with nothing but the connection IDs
 * of both sides (RFC 10069 5.1). */
static void srvrun_mp_start(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  srvrun_pth* p    = &c->pth[c->l.txp];
  srvrun_mig  mig  = p->mig;
  peercid     pcid = p->pcid;
  srvrun_pth_init(cfg, p, &k->peer, k->fd);
  p->mig         = mig;
  p->pcid        = pcid;
  p->path.seeded = 1;
}

static void srvrun_mp_opened(srvrun_conn* c) {
  c->mp.slot[c->l.txp].st = MPATH_OPEN;
  srvrun_pmtu_rechunk(c, c->l.txp);
}

void srvrun_mp_validated(srvrun_conn* c) {
  if (c->mp.slot[c->l.txp].st == MPATH_VALIDATING) {
    srvrun_mp_opened(c);
  }
}

/* The send path's slot is in use from now on; 0 if it is refused instead (RFC
 * 10069 4.2.1). */
static int srvrun_mp_admit(
    const srvrun_step_ctx* ctx, srvrun_conn* c, const pathsel_key* k) {
  int known = srvrun_mp_known(c, k);
  if (srvrun_mp_crowded(c, known)) {
    srvrun_mp_abandon(ctx->cfg, c, c->l.txp, SRVRUN_MP_RESOURCES);
    return 0;
  }
  srvrun_mp_start(ctx->cfg, c, k);
  srvrun_path_move(ctx->cfg, c, k); /* takes the connection ID */
  c->mp.slot[c->l.txp].st = MPATH_VALIDATING;
  if (known) {
    c->pth[c->l.txp].path.last_valid = *k;
    srvrun_mp_opened(c);
  }
  return 1;
}

/* Nothing in this step asks for path work any more. */
static void srvrun_mp_ignore(srvrun_conn* c) {
  c->l.path_challenge_rx_n     = 0;
  c->l.path_response_seen_flag = 0;
}

/* The answers to the client's PATH_CHALLENGEs, then s's own. */
static usz srvrun_mp_first_frames(
    srvrun_conn* c, const pathsel_slot* s, u8* pl) {
  usz n   = srvrun_path_challenge_take(c);
  usz pln = srvrun_path_payload(
      pl, FRAME_PATH_RESPONSE, &c->l.path_challenge_rx_data[0][0], n, 0);
  return pln +
         srvrun_path_payload(pl + pln, FRAME_PATH_CHALLENGE, s->data, 1, 0);
}

/* RFC 10069 3.1.1, Figure 4: these and the acknowledgement in one datagram. */
static void srvrun_mp_first_send(
    const srvrun_cfg* cfg, srvrun_conn* c, pathsel_slot* s) {
  u8                   pl[MIN_INITIAL_DATAGRAM];
  usz                  pln  = srvrun_mp_first_frames(c, s, pl);
  const peercid_entry* e    = srvrun_path_cid(cfg, c, &s->key, 0);
  usz                  room = srvrun_path_room(c, &s->key, e->len, pln);
  usz                  al   = wired_srvloop_ack_peek(&c->l, pl + pln, room);
  int sent = srvrun_path_send_pl(cfg, c, &s->key, e, pl, pln + al);
  s->small = sent == SRVRUN_PATH_SMALL;
  if (sent) {
    wired_srvloop_ack_mark_sent(&c->l);
  }
}

/* The path's validation starts. Without random data nothing is sent, and the
 * next tick gives the path up. */
static void srvrun_mp_first(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  pathsel_slot* s = pathsel_claim_free(&c->pth[c->l.txp].path, k);
  if (!srvrun_gen_path_challenge(s->data)) {
    s->in_use = 0;
    return;
  }
  s->first_ms = s->last_ms = c->l.now_ms;
  srvrun_mp_first_send(cfg, c, s);
}

/* The packet opens the path, which is in use from now on. Without a connection
 * ID from the client it stays unused: the ID may only be late, and the client
 * sends its PATH_CHALLENGE again (RFC 10069 3.1). */
static int srvrun_mp_open(
    const srvrun_step_ctx* ctx, srvrun_conn* c, const srvrun_rxmark* mark) {
  pathsel_key k = srvrun_arrival_key(ctx);
  return srvrun_mp_opens(c, mark) && srvrun_path_cid(ctx->cfg, c, &k, 0) &&
         srvrun_mp_admit(ctx, c, &k);
}

/* Start the validation of a path that was just opened, if it needs one. */
static void srvrun_mp_welcome(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  pathsel_key k = srvrun_arrival_key(ctx);
  if (c->mp.slot[c->l.txp].st == MPATH_VALIDATING) {
    srvrun_mp_first(ctx->cfg, c, &k);
  }
}

/* The arrival path validates or is open. */
static int srvrun_mp_live(const srvrun_conn* c) {
  return c->mp.n < 2 || srvrun_pth_next(c, c->l.rxp) == c->l.rxp;
}

/* The path of the datagram is opened if it is new. */
static void srvrun_mp_arrive(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    usz                    dgn,
    const srvrun_rxmark*   mark) {
  c->l.txp = c->l.rxp;
  if (srvrun_mp_live(c)) {
    srvrun_path_note_rx(ctx, c, dgn);
    return;
  }
  if (srvrun_mp_open(ctx, c, mark)) {
    srvrun_path_note_rx(ctx, c, dgn);
    srvrun_mp_welcome(ctx, c);
    return;
  }
  srvrun_mp_ignore(c);
}

int srvrun_mp_on_packet(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    usz                    dgn,
    const srvrun_rxmark*   mark) {
  srvrun_mp_arrive(ctx, c, dgn, mark);
  if (c->l.mp_on) {
    srvrun_mp_take_abandons(ctx->cfg, c);
  }
  return srvrun_mp_live(c);
}
