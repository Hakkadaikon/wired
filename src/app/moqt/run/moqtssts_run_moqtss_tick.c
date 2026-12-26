#include "app/moqt/run/moqtssts_run_impl.h"

static u64  moqtss_decide(wired_moqt_hub* hub, usz sidx, usz k, u64 g);
static int  moqtss_tx_counts(const moqtss_set* st, u64 now_ms, u64 stand_ms);
static void moqtss_tx_noted_all(moqtss_sess* ss, u64 now_ms);
static void moqtss_tick_note(wired_moqt_hub* hub, usz sidx, u64 now_ms);
static void moqtss_tick_observe(wired_moqt_hub* hub, usz sidx, u64 now_ms);
static void moqtss_tick_arm(moqtss_sess* ss, u64 now_ms);
static void moqtss_tick_paced(wired_moqt_hub* hub, usz sidx, u64 now_ms);
static void moqtss_tick_sess(wired_moqt_hub* hub, usz sidx, u64 now_ms);
static int  moqtss_ticks(const wired_moqtrun_peer* p);
static u16  moqtss_shr(u16 v, u64 k);

/* A group's first arrival: the pacing set observes. A Group of any other
 * active backpressure set uses the shared tier just as well, and the pacing
 * set's own screen may be still for long. */
static u64 moqtss_decide(wired_moqt_hub* hub, usz sidx, usz k, u64 g) {
  moqtss_sess* ss = &hub->peers[sidx].ssts;
  u64 pick = moqtss_decide_as(hub, sidx, k, g, moqtss_pacer(ss) == (int)k);
  if (moqtss_paces(&ss->sets[k])) {
    moqssts_bp_started(&ss->bp);
  }
  return pick;
}

/* The alias set slot k forwards for group g, deciding g now if needed. */
u64 moqtss_pick(wired_moqt_hub* hub, usz sidx, usz k, u64 g) {
  const moqtss_dec* e = moqtss_ring_find(&hub->peers[sidx].ssts.sets[k], g);
  return e ? e->pick : moqtss_decide(hub, sidx, k, g);
}

/* ===== tick observation (controller.rs DECISION_INTERVAL) ===== */

static int moqtss_tx_counts(const moqtss_set* st, u64 now_ms, u64 stand_ms) {
  return !st->tx_noted && moqtss_tx_stood(st, now_ms, stand_ms);
}

/* Every stream already standing belongs to the congestion just counted. */
static void moqtss_tx_noted_all(moqtss_sess* ss, u64 now_ms) {
  for (usz k = 0; k < WIRED_MOQTRUN_SSTS_SETS; k++) {
    ss->sets[k].tx_noted |=
        (u8)moqtss_tx_stood(&ss->sets[k], now_ms, MOQTSS_STAND_GROUP_MS);
  }
}

/* Set k's bytes stood stand_ms: congestion evidence like a shed, once per
 * stream -- the tier only takes effect at the next Group, so counting the
 * same queue again would drop tiers that were never tried. */
void moqtss_tx_note(moqtss_sess* ss, usz k, u64 now_ms, u64 stand_ms) {
  if (moqtss_tx_counts(&ss->sets[k], now_ms, stand_ms)) {
    ss->timeouts++;
    moqtss_tx_noted_all(ss, now_ms);
  }
}

static void moqtss_tick_note(wired_moqt_hub* hub, usz sidx, u64 now_ms) {
  u64 stand = u64_max(
      MOQTSS_STAND_TICK_MS, moqtss_min_rtt(hub, sidx) * MOQTSS_STAND_TICK_RTTS);
  for (usz k = 0; k < WIRED_MOQTRUN_SSTS_SETS; k++) {
    moqtss_tx_note(&hub->peers[sidx].ssts, k, now_ms, stand);
  }
}

/* One observation over the session's backpressure sets: moqssts_bp_decide
 * observes depth + resets and clamps the tier; the picks are not recorded
 * (each group is still decided at its first arrival). */
static void moqtss_tick_observe(wired_moqt_hub* hub, usz sidx, u64 now_ms) {
  moqtss_sess* ss = &hub->peers[sidx].ssts;
  moqtss_view  v;
  ss->bp.tick = 1;
  moqtss_tick_note(hub, sidx, now_ms);
  moqtss_view_of(hub, sidx, MOQSSTS_ALG_BACKPRESSURE, &v);
  moqssts_bp_decide(&ss->bp, v.sets, v.n, v.open, ss->timeouts, v.out);
  ss->timeouts    = 0;
  ss->next_obs_ms = now_ms + MOQTSS_OBS_MS;
}

static void moqtss_tick_arm(moqtss_sess* ss, u64 now_ms) {
  ss->obs_armed   = 1;
  ss->next_obs_ms = now_ms + MOQTSS_OBS_MS;
}

/* Armed: observes when due. Not yet: this tick only arms. Every tick looks
 * at the unsent bytes, so a queue that emptied in between is not taken for
 * a standing one. */
static void moqtss_tick_paced(wired_moqt_hub* hub, usz sidx, u64 now_ms) {
  moqtss_sess* ss = &hub->peers[sidx].ssts;
  moqtss_tx_look(hub, sidx, now_ms);
  if (!ss->obs_armed) {
    moqtss_tick_arm(ss, now_ms);
    return;
  }
  if (now_ms >= ss->next_obs_ms) {
    moqtss_tick_observe(hub, sidx, now_ms);
  }
}

static void moqtss_tick_sess(wired_moqt_hub* hub, usz sidx, u64 now_ms) {
  moqtss_prune(hub, sidx);
  if (moqtss_pacer(&hub->peers[sidx].ssts) >= 0) {
    moqtss_tick_paced(hub, sidx, now_ms);
  }
}

static int moqtss_ticks(const wired_moqtrun_peer* p) {
  return p->in_use && p->ssts.algs;
}

void moqtss_tick(wired_moqt_hub* hub, u64 now_ms) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    if (moqtss_ticks(&hub->peers[i])) {
      moqtss_tick_sess(hub, i, now_ms);
    }
  }
}

/* ===== per-subscription verdict window ===== */

static u16 moqtss_shr(u16 v, u64 k) {
  return k >= MOQTSS_WIN ? 0 : (u16)(v >> k);
}

/* g past the window's top: slide it up so g is its last bit. */
void moqtss_rebase_up(wired_moqtrun_sub* s, u64 g) {
  if (g < s->ssts_base + MOQTSS_WIN) {
    return;
  }
  u64 k         = g - (MOQTSS_WIN - 1) - s->ssts_base;
  s->ssts_known = moqtss_shr(s->ssts_known, k);
  s->ssts_fwd   = moqtss_shr(s->ssts_fwd, k);
  s->ssts_base  = g - (MOQTSS_WIN - 1);
}

/* g below the window (a late older group): slide it down to g. */
void moqtss_rebase_down(wired_moqtrun_sub* s, u64 g) {
  if (g >= s->ssts_base) {
    return;
  }
  u64 k         = s->ssts_base - g;
  s->ssts_known = (u16)(s->ssts_known << k);
  s->ssts_fwd   = (u16)(s->ssts_fwd << k);
  s->ssts_base  = g;
}

/* g below the window fits only while no recorded verdict would be pushed
 * out of the top. */
int moqtss_below_fits(const wired_moqtrun_sub* s, u64 g) {
  u64 k = s->ssts_base - g;
  return k < MOQTSS_WIN && (s->ssts_known >> (MOQTSS_WIN - k)) == 0;
}
