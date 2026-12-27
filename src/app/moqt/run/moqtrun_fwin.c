#include "app/moqt/run/moqtrun_impl.h"

static int  moqtrun_fetch_timed_out(const wired_moqtrun_fetch* f);
static u64  moqtrun_fetch_eor(const wired_moqtrun_fetch* f);
static void moqtrun_fwin_down(
    wired_moqt_hub* hub, const wired_moqtrun_fetch* f, moqtrun_fwin* w);
static int moqtrun_fwin_more(
    const wired_moqtrun_fetch* f, const moqtrun_fwin* w);
static moqctl_loc moqtrun_fwin_from(const wired_moqtrun_fetch* f, u64 g);
static int        moqtrun_fwin_same(
    const moqcache_item* it, const moqcache_item* low, moqctl_loc end);
static int moqtrun_fwin_joins(
    wired_moqt_hub*            hub,
    const wired_moqtrun_fetch* f,
    const moqcache_item*       it,
    moqtrun_fwin*              w);
static int moqtrun_fwin_tail(
    const wired_moqtrun_fetch* f, const moqcache_item* it);
static void moqtrun_fwin_merge(
    wired_moqt_hub*            hub,
    const wired_moqtrun_fetch* f,
    moqcache_item*             it,
    moqtrun_fwin*              w);

int moqtrun_fetch_new_group(const moqfetch_seq* s, u64 group) {
  return !s->have_loc || s->group != group;
}

/* s encodes a fetch stream of draft ver's session: 0x20C from draft-22
 * SS11.4.1, the draft-23 11.4 encoding. */
void moqtrun_fseq_ver(moqfetch_seq* s, int ver) {
  u64 caps         = moqver_caps(ver);
  s->eor_timed_out = (caps & MOQVER_CAP_EOR_TIMED_OUT) != 0;
  s->d23           = (caps & MOQVER_CAP_FETCH_STREAM23) != 0;
}

/* A miss the upstream budget ran out on (or FILL_TIMEOUT 0 forbade
 * asking for) is End of Timed-Out Range, on a fill as on a FETCH
 * (draft-23 3.2.3, 3.4, 9.19.5); anything else -- a miss the hub only
 * infers -- and every miss toward a draft without 0x20C, is End of
 * Unknown Range (3.2.2). */
static int moqtrun_fetch_timed_out(const wired_moqtrun_fetch* f) {
  return f->up_tmo && f->seq.eor_timed_out;
}

static u64 moqtrun_fetch_eor(const wired_moqtrun_fetch* f) {
  return moqtrun_fetch_timed_out(f) ? MOQFETCH_EOR_TIMED_OUT
                                    : MOQFETCH_EOR_UNKNOWN;
}

/* A cache item as a fetch Object (11.4.4.1): Object ID Delta (except
 * where draft-23 11.4.1.1 needs it left out) and Publisher Priority
 * always present (the cache keeps no priority, so the
 * 12.4 default 128), Group ID Delta when the group changes, Subgroup ID
 * zero. An unknown range is an End of Range marker, eor (11.4.4.2). */
void moqtrun_fetch_obj_of(
    moqfetch_obj* o, const moqcache_item* it, const moqfetch_seq* s, u64 eor) {
  bytes_memset(o, 0, sizeof *o);
  o->group  = it->loc.group;
  o->object = it->loc.object;
  o->flags  = eor;
  if (it->unknown) {
    return;
  }
  o->flags = moqfetch_object_flag(s, it->loc.group, it->loc.object) |
             MOQFETCH_F_PRIORITY |
             (moqtrun_fetch_new_group(s, it->loc.group) ? MOQFETCH_F_GROUP : 0);
  o->has_subgroup = 1;
  o->priority     = 128;
  o->payload      = it->payload;
}

int moqtrun_fwin_drained(const moqtrun_fwin* w) {
  return !moqctl_loc_less(w->cursor, w->end);
}

/* The Group a window's exclusive end lies in. */
u64 moqtrun_fwin_group(const moqtrun_fwin* w) {
  return w->end.object ? w->end.group : w->end.group - 1;
}

/* Where f's serving of group g starts. */
static moqctl_loc moqtrun_fwin_from(const wired_moqtrun_fetch* f, u64 g) {
  return g == f->lo.group ? f->lo : moqctl_loc_of(g, 0);
}

/* w moved one group down (11.4.4.1 Descending), clipped to f's lo. */
static void moqtrun_fwin_down(
    wired_moqt_hub* hub, const wired_moqtrun_fetch* f, moqtrun_fwin* w) {
  u64 g     = moqtrun_fwin_group(w) - 1;
  w->end    = moqctl_loc_of(g + 1, 0);
  w->cursor = moqtrun_fsel_fskip(hub, f, moqtrun_fwin_from(f, g), w->end);
}

/* 1 while a drained descending window still has lower groups to serve. */
static int moqtrun_fwin_more(
    const wired_moqtrun_fetch* f, const moqtrun_fwin* w) {
  return f->descending && moqtrun_fwin_drained(w) &&
         moqtrun_fwin_group(w) != f->lo.group;
}

/* low is a range of the same kind as it (Unknown or Gone) up to end. */
static int moqtrun_fwin_same(
    const moqcache_item* it, const moqcache_item* low, moqctl_loc end) {
  return low->unknown && low->gone == it->gone &&
         !moqctl_loc_less(low->next, end);
}

/* 1 with w moved down over the next stretch of groups when that stretch
 * reads like it. */
static int moqtrun_fwin_joins(
    wired_moqt_hub*            hub,
    const wired_moqtrun_fetch* f,
    const moqcache_item*       it,
    moqtrun_fwin*              w) {
  u64           g = moqtrun_fwin_group(w), low;
  moqcache_item below;
  if (g == f->lo.group) {
    return 0;
  }
  /* The stretch reads the same throughout, so its top group stands for it. */
  low =
      u64_max(moqcache_run_low(&hub->cache, f->cache_tag, g - 1), f->lo.group);
  moqcache_item_at(
      &hub->cache, f->cache_tag, moqtrun_fwin_from(f, g - 1),
      moqctl_loc_of(g, 0), &below);
  if (!moqtrun_fwin_same(it, &below, moqctl_loc_of(g, 0))) {
    return 0;
  }
  w->end = moqctl_loc_of(low + 1, 0);
  return 1;
}

/* it is a range closing f's descending window. */
static int moqtrun_fwin_tail(
    const wired_moqtrun_fetch* f, const moqcache_item* it) {
  return f->descending && it->unknown && !moqctl_loc_less(it->next, f->end);
}

/* The window w it leaves f. A descending range that runs on in the groups
 * below goes out as one marker, ending in the lowest of them: it covers
 * everything from the previous item in response order, "the tail of
 * A.Group; all skipped groups" (d22/d23 3.2.2; d18/d19 11.4.4.2 bound a
 * range by the last serialized Object and the marker, whatever the number
 * of groups between). Each round but the last ends at an edge of a Gone
 * range, so their number (moqcache.h MOQCACHE_GONE_MAX) bounds the rounds. */
static void moqtrun_fwin_merge(
    wired_moqt_hub*            hub,
    const wired_moqtrun_fetch* f,
    moqcache_item*             it,
    moqtrun_fwin*              w) {
  w->cursor = it->next;
  w->end    = f->end;
  if (!moqtrun_fwin_tail(f, it)) {
    return;
  }
  while (moqtrun_fwin_joins(hub, f, it, w)) {
    it->loc   = moqctl_loc_prev(w->end);
    w->cursor = w->end;
  }
}

/* w, the window an item left, moved on to what f serves next: the cursor
 * skipped within it, a descending fetch stepped down past any group with
 * nothing to serve (a cached one: an uncached group is an item). Drained =
 * the fetch is over (FIN). */
void moqtrun_fetch_after(
    wired_moqt_hub* hub, const wired_moqtrun_fetch* f, moqtrun_fwin* w) {
  w->cursor = moqtrun_fsel_fskip(hub, f, w->cursor, w->end);
  while (moqtrun_fwin_more(f, w)) {
    moqtrun_fwin_down(hub, f, w);
  }
}

/* Sends the item at f's cursor (FIN on the last); 0 when the transport
 * refused it -- the cursor stays and the item is looked up afresh on the
 * next try. relay_scratch is free here (its doc). */
/* Encodes the item at f's cursor into relay_scratch; returns its length,
 * seq advanced past it and *w the window it leaves. */
usz moqtrun_fetch_encode_one(
    wired_moqt_hub*      hub,
    wired_moqtrun_fetch* f,
    moqfetch_seq*        seq,
    moqtrun_fwin*        w) {
  moqcache_item it;
  moqfetch_obj  o;
  usz           n = 0;
  moqcache_item_at(&hub->cache, f->cache_tag, f->cursor, f->end, &it);
  moqtrun_fwin_merge(hub, f, &it, w);
  moqtrun_fetch_obj_of(
      &o, &it, seq,
      it.gone ? moqtrun_upf_eor_of(MOQFETCH_EOR_GONE, seq)
              : moqtrun_fetch_eor(f));
  moqfetch_obj_put(
      wired_mspan_of(hub->relay_scratch, sizeof hub->relay_scratch), &n, seq,
      &o);
  return n;
}

/* f past the item just sent: its seq, window and liveness stamp. */
void moqtrun_fetch_advance(
    wired_moqt_hub*      hub,
    wired_moqtrun_fetch* f,
    moqfetch_seq         seq,
    const moqtrun_fwin*  w) {
  f->seq        = seq;
  f->cursor     = w->cursor;
  f->end        = w->end;
  f->last_ok_ms = hub->live.last_now_ms;
}
