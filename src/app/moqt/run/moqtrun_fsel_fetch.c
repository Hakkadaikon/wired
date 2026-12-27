#include "app/moqt/run/moqtrun_impl.h"

static u64 moqtrun_fsel_last(const wired_moqtrun_rngrow* r);
static int moqtrun_fsel_id_set(const wired_moqtrun_rngrow* rows, usz n, u8 set);
static void moqtrun_fsel_pick(
    moqcache_pick* k, const wired_moqtrun_rngrow* rows, usz n);

_Static_assert(
    WIRED_MOQTRUN_MAX_FILTER_RANGES <= MOQCACHE_PICK_MAX,
    "a moqcache_pick holds every Range Filter row");

/* Range Filters applied to a FETCH's or fill's Objects (moqtrun_fsel.c's
 * judge, draft-22 3.3.2-3.3.3): the cache walk and upstream items. */

static u64 moqtrun_fsel_last(const wired_moqtrun_rngrow* r) {
  return r->has_end ? r->end : ~(u64)0;
}

/* SetID set tests the Object ID alone. */
static int moqtrun_fsel_id_set(
    const wired_moqtrun_rngrow* rows, usz n, u8 set) {
  int ok = 1;
  for (usz i = 0; i < n; i++) {
    ok &= (rows[i].set_id != set) |
          (rows[i].ptype == MOQCTL_PARAM_OBJECTID_FILTER);
  }
  return ok;
}

/* moqtrun_fsel_pass for a cached Object, whose Object ID is all the cache
 * can tell: no rows pass every Object, a set that tests anything else passes
 * none, and the Ranges of the other sets OR. */
static void moqtrun_fsel_pick(
    moqcache_pick* k, const wired_moqtrun_rngrow* rows, usz n) {
  k->n     = n == 0;
  k->lo[0] = 0;
  k->hi[0] = ~(u64)0;
  for (usz i = 0; i < n; i++) {
    if (moqtrun_fsel_id_set(rows, n, rows[i].set_id)) {
      k->lo[k->n]   = rows[i].start;
      k->hi[k->n++] = moqtrun_fsel_last(&rows[i]);
    }
  }
}

/* moqcache_skip, also past cached Objects rows leave out: the next
 * Location a filtered response serves from. */
moqctl_loc moqtrun_fsel_skip(
    moqcache*                   c,
    u64                         tag,
    const wired_moqtrun_rngrow* rows,
    usz                         n,
    moqctl_loc                  from,
    moqctl_loc                  end) {
  moqcache_pick k;
  moqtrun_fsel_pick(&k, rows, n);
  return moqcache_skip_to(c, tag, from, end, &k);
}

/* moqtrun_fsel_skip over f's own rows and track, kept to the gaps f's
 * draft may leave unmarked (moqtrun_fend_skip). */
moqctl_loc moqtrun_fsel_fskip(
    wired_moqt_hub*            hub,
    const wired_moqtrun_fetch* f,
    moqctl_loc                 from,
    moqctl_loc                 end) {
  return moqtrun_fend_skip(
      hub, f, from,
      moqcache_skip_to(&hub->cache, f->cache_tag, from, end, &f->pick));
}

/* rows (n of them, at most WIRED_MOQTRUN_MAX_FILTER_RANGES) kept on f. */
void moqtrun_fsel_keep(
    wired_moqtrun_fetch* f, const wired_moqtrun_rngrow* rows, usz n) {
  bytes_memcpy(f->rngf, rows, n * sizeof rows[0]);
  f->rngf_n = (u8)n;
  moqtrun_fsel_pick(&f->pick, rows, n);
}

/* params' Range Filters (vetted against MAX_FILTER_RANGES at decode,
 * moqtrun_fetch_verdict) flattened into rows; their count. */
usz moqtrun_fsel_rows(const moqctl_params* params, wired_moqtrun_rngrow* rows) {
  u8 n = 0;
  for (usz i = 0; i < params->n; i++) {
    moqctl_rangefilter f;
    if (moqtrun_rngf_of(&params->items[i], &f)) {
      moqtrun_rngf_rows_add(rows, &n, params->items[i].type, &f);
    }
  }
  return n;
}

/* An upstream fetch Object as a filter sees it (11.4.4: every field). */
int moqtrun_fsel_up_pass(const wired_moqtrun_fetch* f, const moqfetch_obj* o) {
  moqtrun_fsel_obj s = {
      {o->subgroup, o->object, o->priority},
      o->props,
      (u8)(2 | 4 | (o->has_subgroup != 0)),
      (u8)1};
  return moqtrun_fsel_pass(f->rngf, f->rngf_n, &s);
}
