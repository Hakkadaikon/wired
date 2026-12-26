#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* What the receive accounting (srvloop_rxacct.c) knows of how a stream
 * ended. */

static int rxacct_reset_kept(const wired_srvloop* l, int i);
static int rxacct_whole(const wired_srvloop_rxacct* e);
static int rxacct_over(const wired_srvloop_rxacct* e);

/* e's final size is known and every byte below it arrived. */
static int rxacct_whole(const wired_srvloop_rxacct* e) {
  return e->fs.known && e->fs.highest == e->fs.final_size &&
         srvloop_rxgap_none(&e->gaps);
}

/* The same, or a reset gave the rest up. */
static int rxacct_over(const wired_srvloop_rxacct* e) {
  return e->reset_seen || rxacct_whole(e);
}

/* shortcut: an entry retired by a full table had its final size known but
 * maybe a hole left; the stream counts as whole at its next frame. */
int srvloop_rxacct_all_in(const wired_srvloop* l, u64 id) {
  int i = srvloop_rxacct_find(l, id);
  return i >= 0 ? rxacct_over(&l->rxacct[i])
                : wired_srvloop_closed_has(&l->rxacct_done[id & 3], id);
}

/* Replay code for a reset whose record a full table lost: above u32 and
 * outside WT_APPLICATION_ERROR, so raw QUIC (rawq_reset_code_in) and
 * WebTransport both deliver it with no application error code. */
#define SRVLOOP_RESET_CODE_LOST (~0ull)

/* Entry i (-1: none) still carries the peer's reset code. */
static int rxacct_reset_kept(const wired_srvloop* l, int i) {
  return i >= 0 && l->rxacct[i].reset_seen;
}

int srvloop_reset_reliable_in(const wired_srvloop* l, u64 id, u64 n) {
  int i = srvloop_rxacct_find(l, id);
  return rxacct_reset_kept(l, i) && n >= l->rxacct[i].reliable;
}

/* The caller knows stream_id was reset. A record lost to a full table
 * (retired, or claimed afresh: reset_seen 0) is replayed with
 * SRVLOOP_RESET_CODE_LOST: the slot still ends, and the application sees a
 * reset with no application error code (draft-ietf-webtrans-http3-17 4.4),
 * never a code the peer did not send. */
void wired_srvloop_replay_peer_reset(wired_srvloop* l, u64 stream_id) {
  int i    = srvloop_rxacct_find(l, stream_id);
  u64 code = SRVLOOP_RESET_CODE_LOST;
  if (rxacct_reset_kept(l, i)) { /* a held entry has reset_seen */
    code                    = l->rxacct[i].reset_code;
    l->rxacct[i].reset_held = 0;
  }
  srvloop_push_peer_reset(l, stream_id, code, 0);
}
