#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* RFC 9000 4.1 / 4.5: receive accounting for every stream the peer sends
 * on, independent of which table (request, WT, plumbing) reassembles its
 * bytes: the per-stream entry table (the frame side is
 * srvloop_rxacct_frame.c). */

static int  rxacct_is(const wired_srvloop_rxacct* e, u64 id);
static int  rxacct_find(const wired_srvloop* l, u64 id);
static int  rxacct_free_slot(const wired_srvloop* l);
static int  rxacct_known_slot(const wired_srvloop* l);
static void rxacct_retire(wired_srvloop* l, int i);
static int  rxacct_room(wired_srvloop* l);
static int  rxacct_claim(wired_srvloop* l, u64 id);
static int  rxacct_find_or_claim(wired_srvloop* l, u64 id);
static int  rxacct_known_as(const wired_srvloop_rxacct* e, u8 held);
static int  rxacct_known_where(const wired_srvloop* l, u8 held);

void srvloop_rxacct_reset(wired_srvloop* l) {
  for (usz i = 0; i < WIRED_SRVLOOP_RXACCT_CAP; i++) {
    l->rxacct[i].in_use = 0;
  }
  bytes_memset(l->rxacct_done, 0, sizeof l->rxacct_done);
  l->rx_conn_bytes     = 0;
  l->rx_max_data       = 0;
  l->rxacct_grant_lost = 0;
}

static int rxacct_is(const wired_srvloop_rxacct* e, u64 id) {
  return e->in_use && e->stream_id == id;
}

static int rxacct_find(const wired_srvloop* l, u64 id) {
  for (usz i = 0; i < WIRED_SRVLOOP_RXACCT_CAP; i++) {
    if (rxacct_is(&l->rxacct[i], id)) {
      return (int)i;
    }
  }
  return -1;
}

static int rxacct_free_slot(const wired_srvloop* l) {
  for (usz i = 0; i < WIRED_SRVLOOP_RXACCT_CAP; i++) {
    if (!l->rxacct[i].in_use) {
      return (int)i;
    }
  }
  return -1;
}

/* e's final size is known (its bytes are all counted) and its reset_held
 * is held. */
static int rxacct_known_as(const wired_srvloop_rxacct* e, u8 held) {
  return e->fs.known && e->reset_held == held;
}

static int rxacct_known_where(const wired_srvloop* l, u8 held) {
  for (usz i = 0; i < WIRED_SRVLOOP_RXACCT_CAP; i++) {
    if (rxacct_known_as(&l->rxacct[i], held)) {
      return (int)i;
    }
  }
  return -1;
}

/* An entry whose final size is known; one whose reset is held
 * (reset_held's doc) only when no other is, so held entries outlive a busy
 * connection yet never pin the table.
 * shortcut: a held entry retired this way loses its code: a late WT header
 * (or raw QUIC first byte) replays the reset with no application error
 * code (wired_srvloop_replay_peer_reset), and a stream that turns out to be
 * an HTTP/3 request is never cancelled (srvloop_reset_held_requests finds
 * no entry), so it stays an unfinished request until the idle timeout or a
 * retransmitted reset; keep held codes apart from the table if a real peer
 * ever overflows it. */
static int rxacct_known_slot(const wired_srvloop* l) {
  int i = rxacct_known_where(l, 0);
  return i >= 0 ? i : rxacct_known_where(l, 1);
}

static void rxacct_retire(wired_srvloop* l, int i) {
  u64 id = l->rxacct[i].stream_id;
  wired_srvloop_closed_mark(&l->rxacct_done[id & 3], id);
  l->rxacct[i].in_use = 0;
}

/* A free entry, else one retired with its final size known, else -1.
 * shortcut: with every entry live and open, a further stream goes
 * unaccounted -- the peer then has more streams open than its limits allow
 * this table to back. */
static int rxacct_room(wired_srvloop* l) {
  int i = rxacct_free_slot(l);
  if (i >= 0) {
    return i;
  }
  i = rxacct_known_slot(l);
  if (i >= 0) {
    rxacct_retire(l, i);
  }
  return i;
}

static int rxacct_claim(wired_srvloop* l, u64 id) {
  int i = rxacct_room(l);
  if (i >= 0) {
    l->rxacct[i].in_use    = 1;
    l->rxacct[i].stream_id = id;
    finalsize_init(&l->rxacct[i].fs);
    l->rxacct[i].gaps       = (srvloop_rxgap){0};
    l->rxacct[i].max_data   = 0;
    l->rxacct[i].reset_seen = 0;
    l->rxacct[i].reset_held = 0;
    l->rxacct[i].reset_code = 0;
  }
  return i;
}

static int rxacct_find_or_claim(wired_srvloop* l, u64 id) {
  int i = rxacct_find(l, id);
  return i >= 0 ? i : rxacct_claim(l, id);
}

/* id's entry, 0 when it was retired (already fully counted) or none fits.
 * shortcut: rxacct_done's window ceiling counts very old ids as retired. */
wired_srvloop_rxacct* srvloop_rxacct_entry(wired_srvloop* l, u64 id) {
  int i;
  if (wired_srvloop_closed_has(&l->rxacct_done[id & 3], id)) {
    return 0;
  }
  i = rxacct_find_or_claim(l, id);
  return i < 0 ? 0 : &l->rxacct[i];
}

/* A stream already retired has its final size known: its credit no longer
 * matters. Any other miss is the full table (rxacct_room's shortcut), where
 * a limit judged later from the initial credit alone would refuse bytes
 * this grant allowed -- so the per-stream check stands down instead. */
void wired_srvloop_rx_stream_grant(wired_srvloop* l, u64 stream_id, u64 value) {
  int i;
  if (wired_srvloop_closed_has(&l->rxacct_done[stream_id & 3], stream_id)) {
    return;
  }
  i = rxacct_find_or_claim(l, stream_id);
  if (i < 0) {
    l->rxacct_grant_lost = 1;
    return;
  }
  l->rxacct[i].max_data = u64_max(l->rxacct[i].max_data, value);
}

int wired_srvloop_rx_final_known(const wired_srvloop* l, u64 stream_id) {
  int i = rxacct_find(l, stream_id);
  if (i >= 0) {
    return l->rxacct[i].fs.known;
  }
  return wired_srvloop_closed_has(&l->rxacct_done[stream_id & 3], stream_id);
}

u64 wired_srvloop_rx_extent(const wired_srvloop* l, u64 stream_id) {
  int i = rxacct_find(l, stream_id);
  if (i < 0) {
    return 0;
  }
  /* final_size stays 0 until known (finalsize_init) */
  return u64_max(l->rxacct[i].fs.highest, l->rxacct[i].fs.final_size);
}

/* Replay code for a reset whose record a full table lost: above u32 and
 * outside WT_APPLICATION_ERROR, so raw QUIC (rawq_reset_code_in) and
 * WebTransport both deliver it with no application error code. */
#define SRVLOOP_RESET_CODE_LOST (~0ull)

/* Entry i (-1: none) still carries the peer's reset code. */
static int rxacct_reset_kept(const wired_srvloop* l, int i) {
  return i >= 0 && l->rxacct[i].reset_seen;
}

/* The caller knows stream_id was reset. A record lost to a full table
 * (retired, or claimed afresh: reset_seen 0) is replayed with
 * SRVLOOP_RESET_CODE_LOST: the slot still ends, and the application sees a
 * reset with no application error code (draft-ietf-webtrans-http3-17 4.4),
 * never a code the peer did not send. */
void wired_srvloop_replay_peer_reset(wired_srvloop* l, u64 stream_id) {
  int i    = rxacct_find(l, stream_id);
  u64 code = SRVLOOP_RESET_CODE_LOST;
  if (rxacct_reset_kept(l, i)) { /* a held entry has reset_seen */
    code                    = l->rxacct[i].reset_code;
    l->rxacct[i].reset_held = 0;
  }
  srvloop_push_peer_reset(l, stream_id, code, 0);
}
