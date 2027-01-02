#include "app/moqt/run/moqtrun_impl.h"
#include "common/bytes/util/bits.h"

static void moqtrun_subtracks_send_skipped(
    int ver, wired_moqtrun_req* st, const wired_moqtrun_track* t);
static int moqtrun_subtracks_opened(
    wired_moqt_hub*            hub,
    wired_moqtrun_peer*        st_peer,
    wired_moqtrun_req*         q,
    const wired_moqtrun_track* t,
    const wired_moqtrun_req*   st);
static int moqtrun_subtracks_try_open(
    wired_moqt_hub*            hub,
    wired_moqtrun_peer*        st_peer,
    wired_moqtrun_req*         q,
    const wired_moqtrun_track* t,
    const wired_moqtrun_req*   st);
static void moqtrun_subtracks_offer(
    wired_moqt_hub*      hub,
    wired_moqtrun_peer*  st_peer,
    wired_moqtrun_req*   st,
    wired_moqtrun_track* t);
static int moqtrun_subtracks_readable(
    const wired_moqt_hub*      hub,
    const wired_moqtrun_peer*  st_peer,
    const wired_moqtrun_track* t);
static int moqtrun_subtracks_withheld(
    const wired_moqt_hub*     hub,
    const wired_moqtrun_peer* st_peer,
    wired_moqtrun_track*      t);
static void moqtrun_subtracks_attempt(
    wired_moqt_hub*      hub,
    wired_moqtrun_peer*  st_peer,
    wired_moqtrun_req*   st,
    wired_moqtrun_track* t,
    usz                  slot);
static void moqtrun_subtracks_sync_one(
    wired_moqt_hub*      hub,
    wired_moqtrun_req*   st,
    wired_moqtrun_track* t,
    usz                  pub_idx,
    usz                  slot);
static void moqtrun_subtracks_sync_track(
    wired_moqt_hub* hub, usz pub_idx, usz track_idx, const u64* st_mask);
static void moqtrun_subtracks_sync_peer(
    wired_moqt_hub* hub, usz pub_idx, const u64* st_mask);

static void moqtrun_subtracks_send_skipped(
    int ver, wired_moqtrun_req* st, const wired_moqtrun_track* t) {
  moqns_pub_skipped m;
  u8
      msg[WIRED_MOQTRUN_CTL_HDR_MAX + WIRED_MOQTRUN_MAX_NS +
          WIRED_MOQTRUN_MAX_NAME];
  u8  ns[WIRED_MOQTRUN_NS_SUFFIX_CAP]; /* m.ns views into it */
  usz n;
  moqtrun_subtracks_ns_suffix(st, t, wired_mspan_of(ns, sizeof ns), &m.ns);
  m.name = wired_span_of(t->name, t->name_len);
  n      = moqtrun_envelope_put(
      ver, wired_mspan_of(msg, sizeof msg), MOQCTL_T_PUBLISH_SKIPPED,
      moqtrun_subtracks_encode_skip, &m);
  moqtrun_req_queue(st, wired_span_of(msg, n));
}

/* 1 iff q is non-0 and names a successfully opened PUBLISH. */
static int moqtrun_subtracks_opened(
    wired_moqt_hub*            hub,
    wired_moqtrun_peer*        st_peer,
    wired_moqtrun_req*         q,
    const wired_moqtrun_track* t,
    const wired_moqtrun_req*   st) {
  if (!q) {
    return 0;
  }
  return moqtrun_subtracks_open_pub(hub, st_peer, q, t, st);
}

/* 1 iff q names a successfully opened PUBLISH; releases a claimed-but-
 * unopened slot before reporting failure, so the caller's only remaining
 * branch is "sent or not". */
static int moqtrun_subtracks_try_open(
    wired_moqt_hub*            hub,
    wired_moqtrun_peer*        st_peer,
    wired_moqtrun_req*         q,
    const wired_moqtrun_track* t,
    const wired_moqtrun_req*   st) {
  if (moqtrun_subtracks_opened(hub, st_peer, q, t, st)) {
    return 1;
  }
  if (q) {
    q->in_use = 0;
  }
  return 0;
}

/* One candidate (st, t) pair: PUBLISH if its fill (if any) has room and a
 * bidi stream opens, else PUBLISH_SKIPPED (the resource-exhaustion choice
 * settled in design.md section 5) -- and mark the attempt either way
 * (exactly once). */
static void moqtrun_subtracks_offer(
    wired_moqt_hub*      hub,
    wired_moqtrun_peer*  st_peer,
    wired_moqtrun_req*   st,
    wired_moqtrun_track* t) {
  wired_moqtrun_req* q = 0;
  if (moqtrun_subtracks_fill_room(hub, st_peer, t, st)) {
    q = moqtrun_subtracks_claim_slot(hub, st_peer, st->request_id);
  }
  if (!moqtrun_subtracks_try_open(hub, st_peer, q, t, st)) {
    moqtrun_subtracks_send_skipped(st_peer->ver, st, t);
    return;
  }
  moqtrun_subtracks_fill(hub, st_peer, q, t, st);
}

/* st_peer's session may read t (moqtrun_read_allowed): the request's own
 * grant covers its prefix only. Its token, judged with that grant, is not
 * kept, so none is shown here. */
static int moqtrun_subtracks_readable(
    const wired_moqt_hub*      hub,
    const wired_moqtrun_peer*  st_peer,
    const wired_moqtrun_track* t) {
  moqctl_ftn f   = {0};
  usz        off = 0;
  moqctl_ns_take(wired_span_of(t->ns, t->ns_len), &off, &f.ns);
  f.name = wired_span_of(t->name, t->name_len);
  return moqtrun_read_allowed(hub, st_peer->wt, &f, 0);
}

/* t draws nothing at all for st_peer: its session is closing (an
 * authorizer may have closed it on an earlier track), it holds t already,
 * or it may not read t -- a PUBLISH_SKIPPED would name the track. */
static int moqtrun_subtracks_withheld(
    const wired_moqt_hub*     hub,
    const wired_moqtrun_peer* st_peer,
    wired_moqtrun_track*      t) {
  if (st_peer->closing) {
    return 1;
  }
  return moqtrun_subtracks_blocked(st_peer, t, (usz)(st_peer - hub->peers)) ||
         !moqtrun_subtracks_readable(hub, st_peer, t);
}

/* A session already subscribed to t (a held SUBSCRIBE that t's PUBLISH
 * resolved, moqtrun_rdv_resolve) is marked tried with nothing sent:
 * 18/19 9.5, 22 7.6 / 23 7.7 "MUST NOT also forward the PUBLISH to that
 * subscriber" (moqtrun_subtracks_blocked). So is a track it may not read
 * (moqtrun_subtracks_withheld). */
static void moqtrun_subtracks_attempt(
    wired_moqt_hub*      hub,
    wired_moqtrun_peer*  st_peer,
    wired_moqtrun_req*   st,
    wired_moqtrun_track* t,
    usz                  slot) {
  if (!moqtrun_subtracks_withheld(hub, st_peer, t)) {
    moqtrun_subtracks_offer(hub, st_peer, st, t);
  }
  moqtrun_subtracks_mark_tried(st, t, slot);
}

/* One (SUBSCRIBE_TRACKS, track) pair at hub->reqs[i]: attempts it when it
 * is both a live SUBSCRIBE_TRACKS and a fresh candidate, else a no-op --
 * split out so the scanning loop above carries no branches of its own. */
static void moqtrun_subtracks_sync_one(
    wired_moqt_hub*      hub,
    wired_moqtrun_req*   st,
    wired_moqtrun_track* t,
    usz                  pub_idx,
    usz                  slot) {
  wired_moqtrun_peer* sp;
  usz                 st_idx;
  if (!moqtrun_disc_is(st, MOQCTL_T_SUBSCRIBE_TRACKS)) {
    return;
  }
  sp     = moqtrun_find_by_wt(hub, st->wt);
  st_idx = (usz)(sp - hub->peers);
  if (moqtrun_subtracks_candidate(st, t, pub_idx, st_idx, slot)) {
    moqtrun_subtracks_attempt(hub, sp, st, t, slot);
  }
}

/* Every live SUBSCRIBE_TRACKS (st_mask, moqtrun_disc_live_mask) against one
 * track of peer pub_idx. moqtrun_subtracks_sync_one re-checks each request,
 * so one an earlier offer in this pass ended is skipped. */
static void moqtrun_subtracks_sync_track(
    wired_moqt_hub* hub, usz pub_idx, usz track_idx, const u64* st_mask) {
  wired_moqtrun_track* t    = &hub->peers[pub_idx].tracks[track_idx];
  usz                  slot = moqtrun_subtracks_slot(pub_idx, track_idx);
  for (usz w = 0; w < WIRED_MOQTRUN_REQ_WORDS; w++) {
    for (u64 m = st_mask[w]; m; m &= m - 1) {
      moqtrun_subtracks_sync_one(
          hub, &hub->reqs[w * 64 + bits_ctz64(m)], t, pub_idx, slot);
    }
  }
}

static void moqtrun_subtracks_sync_peer(
    wired_moqt_hub* hub, usz pub_idx, const u64* st_mask) {
  for (usz ti = 0; ti < WIRED_MOQTRUN_MAX_TRACKS_PER_PEER; ti++) {
    moqtrun_subtracks_sync_track(hub, pub_idx, ti, st_mask);
  }
}

static void moqtrun_subtracks_sync_peers(
    wired_moqt_hub* hub, const u64* st_mask) {
  for (usz pi = 0; pi < WIRED_MOQTRUN_MAX_SESSIONS; pi++) {
    if (hub->peers[pi].in_use) {
      moqtrun_subtracks_sync_peer(hub, pi, st_mask);
    }
  }
}

/* Runs every tick: with no SUBSCRIBE_TRACKS open (the common case) it costs
 * one pass over reqs[], not sessions * tracks * reqs. */
void moqtrun_subtracks_sync(wired_moqt_hub* hub) {
  u64 st_mask[WIRED_MOQTRUN_REQ_WORDS] = {0};
  if (moqtrun_disc_live_mask(hub, MOQCTL_T_SUBSCRIBE_TRACKS, st_mask)) {
    moqtrun_subtracks_sync_peers(hub, st_mask);
  }
}

/* A track's retirement (unpublish / slot reuse): every PUBLISH
 * stream this hub opened for it is reset, dangling-free, the same
 * fill-design pattern moqtrun_fills_upstream_gone uses for fetch fills.
 * Already-answered (q->live, REQUEST_OK) slots are reset too -- the
 * SUBSCRIBE_TRACKS-established subscription cannot outlive the track that
 * no longer exists, unlike a SUBSCRIBE_TRACKS cancel, which leaves
 * them alone. One that already ended with a PUBLISH_DONE is not
 * (moqtrun_subtracks_pub_ended). */
int moqtrun_subtracks_pub_of_tag(const wired_moqtrun_req* q, u64 tag) {
  return q->in_use && q->pub_origin_rid && q->pub_track_tag == tag;
}
