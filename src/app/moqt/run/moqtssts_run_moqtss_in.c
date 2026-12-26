#include "app/moqt/run/moqtrun_impl.h"
#include "app/moqt/run/moqtssts_run_impl.h"

static int moqtss_sub_is(const wired_moqtrun_sub* s, usz sidx, u64 alias);
static int moqtss_feeds(
    const wired_moqtrun_track* t, const wired_moqtrun_relay* relay, usz i);
static u64 moqtss_open_of(const wired_moqtrun_track* t, usz i);
static int moqtss_in_subs(
    const wired_moqtrun_track* t, usz sidx, u64 alias, u64* open);
static int moqtss_on_track(
    const wired_moqtrun_track* t, usz sidx, u64 alias, u64* open);
static int moqtss_in_tracks(
    const wired_moqtrun_peer* p, usz sidx, u64 alias, u64* open);
static int moqtss_on_peer(
    const wired_moqtrun_peer* p, usz sidx, u64 alias, u64* open);
static void moqtss_tx_mark(moqtss_set* st, int busy, u64 now_ms);
static int  moqtss_tx_waits(
    const wired_moqt_hub* hub, const moqtss_set* st, wired_wt_session* wt);

/* Set properties: the most recently received assignment wins. */
void moqtss_set_props(moqtss_set* st, const moqctl_ssa* a) {
  st->algorithm_id = a->algorithm_id;
  st->weight       = a->weight;
  st->activate     = a->activate;
  st->rank         = a->rank;
}

/* ===== subscriptions behind the members ===== */

static int moqtss_sub_is(const wired_moqtrun_sub* s, usz sidx, u64 alias) {
  return s->active && s->session_idx == sidx && s->track_alias == alias;
}

/* relay still feeds a stream of sub slot i. One superseded by a newer Group
 * does not: the hub gave it up, only the publisher's next round or FIN is
 * missing to clear the entry (moqtrun_relay_stale_cut). */
static int moqtss_feeds(
    const wired_moqtrun_track* t, const wired_moqtrun_relay* relay, usz i) {
  return relay->in_use && relay->sub_stream_set[i] &&
         !moqtrun_relay_stale_for(&t->subs[i], relay);
}

/* Open subscriber streams of track's sub slot i (relays carrying it). */
static u64 moqtss_open_of(const wired_moqtrun_track* t, usz i) {
  u64 n = 0;
  for (usz r = 0; r < WIRED_MOQTRUN_MAX_RELAYS; r++) {
    n += (u64)moqtss_feeds(t, &t->relays[r], i);
  }
  return n;
}

static int moqtss_in_subs(
    const wired_moqtrun_track* t, usz sidx, u64 alias, u64* open) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SUBS; i++) {
    if (moqtss_sub_is(&t->subs[i], sidx, alias)) {
      *open = moqtss_open_of(t, i);
      return 1;
    }
  }
  return 0;
}

static int moqtss_on_track(
    const wired_moqtrun_track* t, usz sidx, u64 alias, u64* open) {
  return t->in_use && moqtss_in_subs(t, sidx, alias, open);
}

static int moqtss_in_tracks(
    const wired_moqtrun_peer* p, usz sidx, u64 alias, u64* open) {
  for (usz t = 0; t < WIRED_MOQTRUN_MAX_TRACKS_PER_PEER; t++) {
    if (moqtss_on_track(&p->tracks[t], sidx, alias, open)) {
      return 1;
    }
  }
  return 0;
}

static int moqtss_on_peer(
    const wired_moqtrun_peer* p, usz sidx, u64 alias, u64* open) {
  return p->in_use && moqtss_in_tracks(p, sidx, alias, open);
}

/* 1 iff session sidx still holds an active subscription under alias;
 * its open stream count in *open. */
int moqtss_live(const wired_moqt_hub* hub, usz sidx, u64 alias, u64* open) {
  *open = 0;
  for (usz p = 0; p < WIRED_MOQTRUN_MAX_SESSIONS; p++) {
    if (moqtss_on_peer(&hub->peers[p], sidx, alias, open)) {
      return 1;
    }
  }
  return 0;
}

/* Drops slot k's members whose subscription is gone; the set itself once
 * empty (switching_set.rs remove). */
void moqtss_prune_set(
    const wired_moqt_hub* hub, moqtss_sess* ss, usz sidx, usz k) {
  moqtss_set* st = &ss->sets[k];
  u64         open;
  for (usz i = st->n; i > 0; i--) {
    if (!moqtss_live(hub, sidx, st->m[i - 1].alias, &open)) {
      moqtss_member_remove(st, i - 1);
    }
  }
  moqtss_drop_if_empty(ss, k);
}

/* ===== unsent bytes standing on a set's stream ===== */

/* Unsent bytes of stream sid (0: none) on wt, 0 without the call. On QMux
 * they include the ring all streams share, so a stream that has drained can
 * still read as unsent; resetting it then saves nothing. */
u64 moqtss_unsent(const wired_moqt_hub* hub, wired_wt_session* wt, u64 sid) {
  return hub->io.stream_unsent && sid ? hub->io.stream_unsent(wt, sid) : 0;
}

/* Session sidx's minimum RTT (io.min_rtt_ms), 0 when unknown. */
u64 moqtss_min_rtt(const wired_moqt_hub* hub, usz sidx) {
  return hub->io.min_rtt_ms ? hub->io.min_rtt_ms(hub->peers[sidx].wt) : 0;
}

u64 moqtss_stand_group(const wired_moqt_hub* hub, usz sidx) {
  return u64_max(MOQTSS_STAND_GROUP_MS, moqtss_min_rtt(hub, sidx));
}

static void moqtss_tx_mark(moqtss_set* st, int busy, u64 now_ms) {
  st->tx_since_ms = st->tx_busy ? st->tx_since_ms : now_ms;
  st->tx_busy     = (u8)busy;
}

int moqtss_tx_stood(const moqtss_set* st, u64 now_ms, u64 stand_ms) {
  return st->tx_busy && now_ms - st->tx_since_ms >= stand_ms;
}

/* st paces and its stream has unsent bytes. A set that does not pace is
 * not looked at, so what was seen on it is forgotten. */
static int moqtss_tx_waits(
    const wired_moqt_hub* hub, const moqtss_set* st, wired_wt_session* wt) {
  return moqtss_paces(st) && moqtss_unsent(hub, wt, st->tx_sid) != 0;
}

/* One look at every active backpressure set's stream; bp.busy tells
 * whether bytes stand on any of them. */
void moqtss_tx_look(wired_moqt_hub* hub, usz sidx, u64 now_ms) {
  wired_moqtrun_peer* p     = &hub->peers[sidx];
  u64                 stand = moqtss_stand_group(hub, sidx);
  p->ssts.bp.busy           = 0;
  for (usz k = 0; k < WIRED_MOQTRUN_SSTS_SETS; k++) {
    moqtss_set* st = &p->ssts.sets[k];
    moqtss_tx_mark(st, moqtss_tx_waits(hub, st, p->wt), now_ms);
    p->ssts.bp.busy |= moqtss_tx_stood(st, now_ms, stand);
  }
}
