#include "app/moqt/run/moqtrun_impl.h"

static int moqtrun_frag_slot_free(const wired_moqt_hub* hub, usz i);
static i32 moqtrun_frag_take_free(wired_moqt_hub* hub, wired_moqtrun_relay* r);
static i32 moqtrun_frag_slot_for(
    wired_moqt_hub* hub, wired_moqtrun_relay* relay, usz n);
static u64 moqtrun_relay_born(
    const wired_moqt_hub* hub, const wired_moqtrun_relay* r, u64 now);
static usz moqtrun_frag_join(
    wired_moqt_hub* hub, const wired_moqtrun_relay* relay, wired_span data);
static int moqtrun_frag_fits(const wired_moqtrun_relay* relay, usz n);
static int moqtrun_frag_extend(
    wired_moqt_hub*      hub,
    wired_moqtrun_relay* relay,
    wired_span           data,
    u64                  born_ms);
static usz moqtrun_frag_round(
    wired_moqt_hub*      hub,
    wired_moqtrun_track* track,
    wired_moqtrun_relay* relay,
    wired_span           data,
    u64                  born_ms);

static int moqtrun_frag_slot_free(const wired_moqt_hub* hub, usz i) {
  const wired_moqtrun_relay* o = hub->frag_owner[i];
  return !o || !o->in_use || o->frag_idx != (i32)i;
}

static i32 moqtrun_frag_take_free(wired_moqt_hub* hub, wired_moqtrun_relay* r) {
  for (usz i = 0; i < WIRED_MOQTRUN_FRAG_POOL; i++) {
    if (moqtrun_frag_slot_free(hub, i)) {
      hub->frag_owner[i] = r;
      return (i32)i;
    }
  }
  return -1;
}

/* The pool buffer that will hold an n-byte fragment for relay: the one it
 * already holds, else a free one; -1 when n is over the limit or the pool
 * is exhausted. */
static i32 moqtrun_frag_slot_for(
    wired_moqt_hub* hub, wired_moqtrun_relay* relay, usz n) {
  if (n >= WIRED_MOQTRUN_RELAY_FRAG_MAX) {
    return -1;
  }
  if (relay->frag_idx >= 0) {
    return relay->frag_idx;
  }
  return moqtrun_frag_take_free(hub, relay);
}

int moqtrun_relay_poisoned(const wired_moqtrun_relay* relay) {
  return relay->frag_idx == MOQTRUN_FRAG_POISONED;
}

/* Gives relay's fragment buffer (if any) back to the pool. */
void moqtrun_frag_release(wired_moqtrun_relay* relay) {
  relay->frag_idx = -1;
  relay->frag_len = 0;
}

/* Teardown-side release: a poisoned relay holds no buffer, and keeps its
 * mark so it stays sunk (moqtrun_relay_sink) instead of decoding again.
 * An unused entry is skipped: its fields may never have been written, and
 * its buffer already counts as free (moqtrun_frag_slot_free). */
void moqtrun_frag_release_unless_poisoned(wired_moqtrun_relay* relay) {
  if (relay->in_use && !moqtrun_relay_poisoned(relay)) {
    moqtrun_frag_release(relay);
  }
}

/* An n-byte tail with no buffer to wait in is dropped: counted, and the
 * relay poisoned (moqtrun_relay_end_poisoned ends its subscriber side). */
void moqtrun_frag_drop(wired_moqt_hub* hub, wired_moqtrun_relay* relay, usz n) {
  if (n == 0) {
    return;
  }
  relay->frag_idx = MOQTRUN_FRAG_POISONED;
  hub->stat_frag_drop++;
}

/* Saves the undelivered tail (bytes past the last complete Object) as the
 * relay's fragment for the next delivery, in a buffer from the hub's
 * shared pool (released once nothing is held). A tail of
 * WIRED_MOQTRUN_RELAY_FRAG_MAX bytes or more belongs to an Object over the
 * relayable limit and can never complete, and one finding the pool
 * exhausted has nowhere to wait -- both are dropped (counted on the hub)
 * and the relay is poisoned: everything after the tail starts mid-Object,
 * so the stream relays nothing more (moqtrun_relay_continue). */
void moqtrun_relay_save_frag(
    wired_moqt_hub*      hub,
    wired_moqtrun_relay* relay,
    const u8*            p,
    usz                  n,
    u64                  born_ms) {
  i32 slot = n ? moqtrun_frag_slot_for(hub, relay, n) : -1;
  moqtrun_frag_release(relay);
  if (slot < 0) {
    moqtrun_frag_drop(hub, relay, n);
    return;
  }
  bytes_memcpy(hub->frag_pool[slot], p, n);
  relay->frag_idx = slot;
  relay->frag_len = n;
  relay->frag_ms  = born_ms;
}

/* When the first Object a delivery's whole Objects start with got its
 * whole header (draft-23 9.19.4 Table 1, draft-22 the same: the
 * OBJECT_DELIVERY_TIMEOUT clock starts at "the last byte of the object
 * header"): the held fragment's arrival once that fragment holds its
 * header, else now -- the header completes in this delivery. A tail saved
 * header-torn is so restamped by the delivery completing it.
 *
 * shortcut: draft-18/19 start at the first payload byte, which differs
 * only when a delivery ends exactly at a header's end; gate it per draft
 * if that boundary ever matters. */
static u64 moqtrun_relay_born(
    const wired_moqt_hub* hub, const wired_moqtrun_relay* r, u64 now) {
  moqdata_obj o;
  return moqtrun_cut_head(hub, r, &o) ? r->frag_ms : now;
}

/* relay's held fragment, then data, in hub->relay_scratch; their length. */
static usz moqtrun_frag_join(
    wired_moqt_hub* hub, const wired_moqtrun_relay* relay, wired_span data) {
  if (relay->frag_idx >= 0) {
    bytes_memcpy(
        hub->relay_scratch, hub->frag_pool[relay->frag_idx], relay->frag_len);
  }
  bytes_memcpy(hub->relay_scratch + relay->frag_len, data.p, data.n);
  return relay->frag_len + data.n;
}

/* relay holds a fragment and n more bytes fit its buffer. */
static int moqtrun_frag_fits(const wired_moqtrun_relay* relay, usz n) {
  return relay->frag_idx >= 0 &&
         relay->frag_len + n < WIRED_MOQTRUN_RELAY_FRAG_MAX;
}

/* data written behind relay's held fragment and, when the Object is still
 * torn after it, held there: the bytes already held are not copied again
 * with every piece of a long Object. 0, with the fragment as it was, when
 * the delivery needs the whole round (moqtrun_frag_round). */
static int moqtrun_frag_extend(
    wired_moqt_hub*      hub,
    wired_moqtrun_relay* relay,
    wired_span           data,
    u64                  born_ms) {
  usz            off = 0;
  moqdata_objseq seq = relay->seq;
  moqdata_obj    o;
  if (!moqtrun_frag_fits(relay, data.n)) {
    return 0;
  }
  u8* held = hub->frag_pool[relay->frag_idx];
  usz n    = relay->frag_len + data.n;
  bytes_memcpy(held + relay->frag_len, data.p, data.n);
  if (moqdata_obj_take(wired_span_of(held, n), &off, &seq, &o) !=
      MOQDATA_INSUFFICIENT) {
    return 0;
  }
  relay->frag_len = n;
  relay->frag_ms  = born_ms;
  return 1;
}

/* Joins the held fragment and data in hub->relay_scratch, decodes the
 * whole Objects and holds the tail; the whole Objects' length. A held
 * fragment is normally under one Object (a head cut at a nonexistent
 * Object can hold whole ones), so a tail past a whole one starts in this
 * delivery; with none it still starts at born_ms. */
static usz moqtrun_frag_round(
    wired_moqt_hub*      hub,
    wired_moqtrun_track* track,
    wired_moqtrun_relay* relay,
    wired_span           data,
    u64                  born_ms) {
  usz total = moqtrun_frag_join(hub, relay, data);
  usz off   = 0;
  moqtrun_decode_object_loop(
      hub, wired_span_of(hub->relay_scratch, total), &off, &relay->seq,
      relay->group_id, track);
  moqtrun_relay_save_frag(
      hub, relay, hub->relay_scratch + off, total - off,
      off ? hub->live.last_now_ms : born_ms);
  return off;
}

/* Object-boundary normalization (wired_moqtrun_relay's frag doc): prepends
 * the relay's held fragment to this delivery in hub->relay_scratch, finds
 * the last complete Object boundary, keeps the tail past it as the next
 * fragment, and returns the whole-Objects prefix -- the only bytes safe to
 * forward as a round, because a forwarded round can be dropped per
 * subscriber and a dropped round must never end mid-Object (the tail
 * itself goes out through moqtrun_cut_push); Objects recorded
 * nonexistent are cut out of it (moqtrun_gone_round). A delivery that
 * leaves the held Object torn is appended to it in place instead
 * (moqtrun_frag_extend). Decoding continues the
 * stream's own Object sequence (relay->seq, set from its SUBGROUP_HEADER
 * by moqtrun_relay_start), so each Object's ID counts toward the track's
 * Largest. *seq0_out receives the downstream chaining state as it was
 * BEFORE this round (relay->seq / dseq are advanced past it) -- a caller
 * cutting the returned span to one subscriber's End Object re-decodes
 * from this same starting point (moqtrun_wire_cutoff). */
wired_span moqtrun_relay_normalize(
    wired_moqt_hub*      hub,
    wired_moqtrun_track* track,
    wired_moqtrun_relay* relay,
    wired_span           data,
    u64*                 born_ms,
    moqdata_objseq*      seq0_out) {
  *born_ms  = moqtrun_relay_born(hub, relay, hub->live.last_now_ms);
  *seq0_out = relay->seq;
  usz off   = moqtrun_frag_extend(hub, relay, data, *born_ms)
                  ? 0
                  : moqtrun_frag_round(hub, track, relay, data, *born_ms);
  return moqtrun_gone_round(
      hub, track, relay, wired_span_of(hub->relay_scratch, off), seq0_out);
}
