#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"
#include "transport/packet/frame/frame/mpfr.h"

/* --- RFC 9000 5.1.1/5.1.2/19.16: the peer retiring our connection IDs ---
 *
 * The server keeps two issued IDs live for each path (RFC 10069 3.2). On
 * slot 0 they are the handshake's (scid) and the spare (l.spare_cid); those
 * of the others are only in the routing table. When the peer retires one, it
 * is replaced by a fresh ID with the path's next sequence number -- routed
 * from now on in its place, the retired one no longer -- and announced in a
 * frame kept until ACKed (13.3), so the peer always has an ID to migrate to.
 * No ID is ever asked back: Retire Prior To stays 0. */

/* Slot holds the handshake's path. */
static int srvrun_own_first(const srvrun_conn* c, int slot) {
  return slot == 0 && c->mp.slot[0].id == 0;
}

/* The sequence number slot's next ID gets. */
static u64 srvrun_own_next(const srvrun_conn* c, int slot) {
  /* scid is path 0's 0 */
  return u64_max(c->pth[slot].mig.next, (u64)srvrun_own_first(c, slot));
}

/* f is slot's which-th ID from now on. */
static void srvrun_own_note(
    srvrun_conn* c, int slot, int which, const ncid_frame* f) {
  srvrun_mig* m = &c->pth[slot].mig;
  if (which) {
    m->spare = f->seq;
  } else {
    m->scid = f->seq;
  }
  m->next = f->seq + 1;
}

/* Packets to f, slot's which-th ID, are routed to c, those to the one it
 * replaces no longer. Returns 2 if that takes a srvrun_own_reindex, else 1.
 * shortcut: until then srvrun_issue_cid does not see f, so with connection IDs
 * of one or two bytes a batch may hold the same one twice; rebuild after each
 * for such lengths if they are ever used. */
static int srvrun_own_route(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    int                    slot,
    int                    which,
    const ncid_frame*      f) {
  if (slot == 0) {
    bytes_memcpy(which ? c->l.spare_cid : c->scid, f->cid, f->cid_len);
  }
  return conntable_put_path_cid(
      ctx->st->table, WIRED_CONNTABLE_CAP, (int)(c - ctx->st->conns), slot,
      which, wired_span_of(f->cid, f->cid_len));
}

void srvrun_own_reindex(const srvrun_step_ctx* ctx, int r) {
  if (r == 2) {
    conntable_reindex(ctx->st->table, WIRED_CONNTABLE_CAP);
  }
}

/* RFC 9000 19.15: the frame announcing f for slot's path; with multipath
 * RFC 10069 4.4's, for path ID 0 too. */
static usz srvrun_own_encode(
    const srvrun_conn* c, int slot, const ncid_frame* f, wired_mspan out) {
  return c->l.mp_on ? mpfr_ncid_encode(out.p, out.n, c->mp.slot[slot].id, f)
                    : ncid_encode(out.p, out.n, f);
}

/* The reset token is derived from the worker's static reset key (RFC 9000
 * 10.3.2: it must be reproducible from the CID when the reset is later built
 * for it). */
int srvrun_own_make(
    const srvrun_step_ctx* ctx,
    srvrun_conn*           c,
    int                    slot,
    int                    which,
    wired_obuf*            pl) {
  ncid_frame f = {srvrun_own_next(c, slot), 0, c->s.sdrv.iscid_len, {0}, {0}};
  int        r;
  if (!srvrun_issue_cid(ctx->cfg, ctx->st->table, f.cid, f.cid_len)) {
    return 0;
  }
  srvrun_own_note(c, slot, which, &f);
  r = srvrun_own_route(ctx, c, slot, which, &f);
  srvboot_reset_token(ctx->cfg->id, f.cid, f.cid_len, f.token);
  pl->len = srvrun_own_encode(c, slot, &f, wired_mspan_of(pl->p, pl->cap));
  return r;
}

/* The same, sent. */
static int srvrun_own_issue(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot, int which) {
  u8         pl[SRVRUN_RST_PL];
  wired_obuf ob = obuf_of(pl, sizeof pl);
  int        r  = srvrun_own_make(ctx, c, slot, which, &ob);
  srvrun_send_kept(ctx->cfg, c, pl, ob.len, "NEW_CONNECTION_ID sent\n");
  return r;
}

/* RFC 9000 19.16, RFC 10069 4.7: naming an ID never issued is a
 * PROTOCOL_VIOLATION. */
static void srvrun_check_claimed(srvrun_conn* c, int slot) {
  if (c->l.ids[slot].claimed > srvrun_own_next(c, slot)) {
    srvrun_path_note_err(c, ERR_PROTOCOL_VIOLATION);
  }
}

/* A retired ID of slot, whose path was not given up, is still to be replaced,
 * and the frame for the new one can be kept until ACKed (13.3). */
static int srvrun_own_owed(srvrun_conn* c, int slot) {
  return c->l.ids[slot].retire_hit && c->mp.slot[slot].st != MPATH_RETAINED &&
         srvrun_rst_room(c);
}

/* Replace the first of them. Without random data it stays to be replaced and
 * the result is 0. */
static int srvrun_own_replace_one(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  srvloop_ids* o = &c->l.ids[slot];
  int r = srvrun_own_issue(ctx, c, slot, (int)bits_ctz64(o->retire_hit));
  if (r) {
    o->retire_hit &= (u8)(o->retire_hit - 1);
  }
  return r;
}

/* Replace what is retired of slot's IDs. Returns 2 if the routing index has to
 * be rebuilt. */
static int srvrun_own_replace(
    const srvrun_step_ctx* ctx, srvrun_conn* c, int slot) {
  int r = 0, one = 1;
  while (one && srvrun_own_owed(c, slot)) {
    one = srvrun_own_replace_one(ctx, c, slot);
    r   = (int)u64_max((u64)r, (u64)one);
  }
  return r;
}

void srvrun_own_replace_all(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  int r = 0;
  for (int i = 0; i < c->mp.n; i++) {
    r = (int)u64_max((u64)r, (u64)srvrun_own_replace(ctx, c, i));
  }
  srvrun_own_reindex(ctx, r);
}

/* What this step's frames say about the server's IDs (a violation closes at
 * the step's end, srvrun_close_on_cid; a repeat of a retired one is
 * ignored). */
void srvrun_path_take_retires(const srvrun_step_ctx* ctx, srvrun_conn* c) {
  for (int i = 0; i < c->mp.n; i++) {
    srvrun_check_claimed(c, i);
  }
  srvrun_own_replace_all(ctx, c);
}

/* How many IDs of slot's path are live. */
static u8 srvrun_own_n(const srvrun_conn* c, int slot) {
  if (srvrun_own_first(c, slot)) {
    return c->l.spare_cid_len ? 2 : 1;
  }
  return (u8)u64_min(c->pth[slot].mig.next, 2);
}

/* What the step needs to apply connection ID frames as it reads them: the
 * pools of the peer's IDs and the numbers of the server's own live ones. */
void srvrun_note_cids(srvrun_conn* c) {
  for (int i = 0; i < c->mp.n; i++) {
    srvloop_ids* o = &c->l.ids[i];
    o->pool        = &c->pth[i].pcid;
    o->own_seq[0]  = c->pth[i].mig.scid;
    o->own_seq[1]  = c->pth[i].mig.spare;
    o->own_n       = srvrun_own_n(c, i);
  }
}
