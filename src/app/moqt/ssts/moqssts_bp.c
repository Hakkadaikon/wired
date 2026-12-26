#include "app/moqt/ssts/moqssts_impl.h"

static void moqssts_bp_trial(moqssts_bp* st);
static void moqssts_bp_trial_failed(moqssts_bp* st);
static int  moqssts_bp_waits(const moqssts_bp* st);
static int  moqssts_bp_shallow(moqssts_bp* st);
static void moqssts_bp_arm(moqssts_bp* st, u64 before);
static int  moqssts_bp_clear(moqssts_bp* st);
static int  moqssts_bp_congested(moqssts_bp* st, u64 depth);
static int  moqssts_bp_drop(moqssts_bp* st);
static int  moqssts_bp_timeout_hit(const moqssts_bp* st, moqssts_obs ob);
static int  moqssts_bp_rising_hit(const moqssts_bp* st);
static int  moqssts_bp_rising(moqssts_bp* st, u64 depth, u64 ref);
static int  moqssts_bp_cooldown(moqssts_bp* st, moqssts_obs ob);
static u64  moqssts_bp_max_index(const moqssts_set* sets, usz n);
static int  moqssts_bp_pick(u64 tier, const moqssts_set* s);

/* A Group starts and the link is clear: one step of the last upshift's
 * trial. Surviving it, the link carries the tier and the next wait is the
 * plain clear streak again. */
static void moqssts_bp_trial(moqssts_bp* st) {
  if (st->tick || !st->probe) {
    return;
  }
  st->probe--;
  st->backoff *= st->probe != 0;
}

/* Congestion inside the trial: the link does not carry the new tier. Each
 * such failure doubles the wait, or the tier would swing for ever between
 * one that fits and one that does not. */
static void moqssts_bp_trial_failed(moqssts_bp* st) {
  if (!st->probe) {
    return;
  }
  st->probe   = 0;
  st->backoff = u64_min(
      u64_max(st->backoff, MOQSSTS_UPSHIFT_GOP_STREAK) * 2,
      MOQSSTS_BACKOFF_MAX);
  st->hold = st->backoff;
}

static int moqssts_bp_waits(const moqssts_bp* st) {
  return st->clear_streak < MOQSSTS_UPSHIFT_GOP_STREAK || st->hold ||
         st->untried;
}

/* Uncongested: leave cooldown, count towards an upshift. high_streak is only
 * nonzero inside cooldown, so clearing it here equals clearing on exit. */
static int moqssts_bp_clear(moqssts_bp* st) {
  int exited      = st->in_cooldown;
  st->in_cooldown = 0;
  st->high_streak = 0;
  st->clear_streak++;
  moqssts_bp_trial(st);
  if (moqssts_bp_waits(st)) {
    return exited ? MOQSSTS_EV_COOLDOWN_EXIT : MOQSSTS_EV_HELD;
  }
  st->tier++;
  st->clear_streak = 0;
  return MOQSSTS_EV_UPSHIFT;
}

/* Congested outside cooldown: drop one tier and start settling down. */
static int moqssts_bp_congested(moqssts_bp* st, u64 depth) {
  st->clear_streak = 0;
  if (depth < MOQSSTS_DOWNSHIFT_DEPTH || st->tier == 0) {
    return MOQSSTS_EV_HELD;
  }
  st->tier--;
  st->in_cooldown  = 1;
  st->cooldown_ref = depth;
  st->high_streak  = 0;
  return MOQSSTS_EV_DOWNSHIFT;
}

static int moqssts_bp_drop(moqssts_bp* st) {
  st->tier--;
  st->high_streak = 0;
  return MOQSSTS_EV_DOWNSHIFT;
}

static int moqssts_bp_timeout_hit(const moqssts_bp* st, moqssts_obs ob) {
  return ob.timed_out && st->tier > 0;
}

static int moqssts_bp_rising_hit(const moqssts_bp* st) {
  return st->high_streak >= MOQSSTS_COOLDOWN_HIGH_STREAK && st->tier > 0;
}

/* Cooldown, no timeout: hold on steady/falling depth, drop after
 * COOLDOWN_HIGH_STREAK consecutive deeper groups. */
static int moqssts_bp_rising(moqssts_bp* st, u64 depth, u64 ref) {
  if (depth <= ref) {
    st->high_streak = 0;
    return MOQSSTS_EV_HELD;
  }
  st->high_streak++;
  if (!moqssts_bp_rising_hit(st)) {
    return MOQSSTS_EV_HELD;
  }
  return moqssts_bp_drop(st);
}

/* Congested during cooldown: a timeout on the tier just tried drops again. */
static int moqssts_bp_cooldown(moqssts_bp* st, moqssts_obs ob) {
  u64 ref          = st->cooldown_ref;
  st->clear_streak = 0;
  st->cooldown_ref = ob.depth;
  if (moqssts_bp_timeout_hit(st, ob)) {
    return moqssts_bp_drop(st);
  }
  return moqssts_bp_rising(st, ob.depth, ref);
}

/* At or below the target depth: clear, unless unsent bytes stand -- those
 * only restart the clear streak. */
static int moqssts_bp_shallow(moqssts_bp* st) {
  if (st->busy) {
    st->clear_streak = 0;
    return MOQSSTS_EV_HELD;
  }
  return moqssts_bp_clear(st);
}

int moqssts_bp_observe(moqssts_bp* st, moqssts_obs ob) {
  st->hold = u64_max(st->hold, 1) - 1; /* runs out on any observation */
  if (ob.depth <= MOQSSTS_DEPTH_TARGET) {
    return moqssts_bp_shallow(st);
  }
  moqssts_bp_trial_failed(st);
  if (st->in_cooldown) {
    return moqssts_bp_cooldown(st, ob);
  }
  return moqssts_bp_congested(st, ob.depth);
}

/* Longest ladder - 1 (0 with no sets): the tier can go no higher. */
static u64 moqssts_bp_max_index(const moqssts_set* sets, usz n) {
  u64 longest = 0;
  for (usz i = 0; i < n; i++) {
    longest = u64_max(longest, moqssts_nmem(&sets[i]));
  }
  return u64_max(longest, 1) - 1;
}

/* Active sets (which have >= 1 member) forward the shared tier, clamped to
 * their own ladder. */
static int moqssts_bp_pick(u64 tier, const moqssts_set* s) {
  if (!moqssts_set_active(s)) {
    return MOQSSTS_NONE;
  }
  return (int)u64_min(tier, moqssts_nmem(s) - 1);
}

/* A trial starts when the tier really rose: at the top rung the clamp
 * cancels the rise, and nothing new is being tried. A fall between Groups
 * is untried until the next one starts. */
static void moqssts_bp_arm(moqssts_bp* st, u64 before) {
  if (st->tier > before) {
    st->probe = MOQSSTS_PROBE_GROUPS;
  }
  st->untried = st->tick & (st->untried | (st->tier < before));
}

int moqssts_bp_decide(
    moqssts_bp*        st,
    const moqssts_set* sets,
    usz                n,
    const u64*         open,
    u64                timeouts,
    int*               out) {
  int ev;
  u64 before = st->tier;
  moqssts_none_all(out, n);
  n  = moqssts_nsets(n);
  ev = moqssts_bp_observe(
      st, moqssts_obs_make(moqssts_active_depth(sets, n, open), timeouts));
  st->tier = u64_min(st->tier, moqssts_bp_max_index(sets, n));
  moqssts_bp_arm(st, before);
  for (usz i = 0; i < n; i++) {
    out[i] = moqssts_bp_pick(st->tier, &sets[i]);
  }
  return ev;
}
