#include "app/http3/server/srvloop/dispatch_impl.h"
#include "common/diag/error/error.h"

static void gather_one_path_response(wired_srvloop* l, wired_span frame);
static int  ncid_well_formed(usz n, const ncid_frame* f);
static void gather_one_ncid(wired_srvloop* l, wired_span frame);
static void gather_one_retire(wired_srvloop* l, wired_span frame);

static void gather_one_path_response(wired_srvloop* l, wired_span frame) {
  if (!path_decode(
          frame.p, frame.n, FRAME_PATH_RESPONSE, l->path_response_data)) {
    return;
  }
  l->path_response_seen_flag = 1;
}

/* RFC 9000 8.2.2/19.18: scan this payload for a PATH_RESPONSE frame,
 * mirroring srvloop_gather_max_data's shape (latch presence + one fixed-size
 * value, no running-high-water-mark comparison needed). A payload carrying more
 * than one PATH_RESPONSE this step is not expected in practice (the peer
 * answers each challenge in its own packet), so only the
 * last one seen is kept -- exactly srvloop_gather_one_max_data's own
 * last-in-step-among-several convention for a single-slot latch. */
int srvloop_gather_path_response(wired_srvloop* l, const u8* payload, usz len) {
  framewalk      it;
  framewalk_item fr;
  int            seen = 0;
  framewalk_init(&it, payload, len);
  while (framewalk_next(&it, &fr)) {
    if (frame_classify(fr.type) != FK_PATH_RESPONSE) {
      continue;
    }
    seen = 1;
    gather_one_path_response(l, wired_span_of(fr.start, fr.remaining));
  }
  return seen;
}

static int ncid_well_formed(usz n, const ncid_frame* f) {
  return n && ncid_check(f->seq, f->retire_prior_to, f->cid_len);
}

static int ncid_in(const peercid* pool, const ncid_frame* f) {
  return pool && peercid_has(pool, f);
}

/* RFC 10069 3.2.1: 1 if the ID in f is one the peer issued for another path
 * than slot's. */
static int ncid_elsewhere(
    const wired_srvloop* l, int slot, const ncid_frame* f) {
  int has = 0;
  for (int i = 0; i < srvloop_path_n(l); i++) {
    has |= i != slot && ncid_in(l->ids[i].pool, f);
  }
  return has;
}

/* RFC 10069 3.2.1: an ID is issued once per connection. */
static int ncid_take(wired_srvloop* l, int slot, const ncid_frame* f) {
  return ncid_elsewhere(l, slot, f) ? ERR_PROTOCOL_VIOLATION
                                    : peercid_add(l->ids[slot].pool, f);
}

void srvloop_ncid_add(wired_srvloop* l, int slot, const ncid_frame* f) {
  if (l->ids[slot].pool && !l->ncid_err) {
    l->ncid_err = ncid_take(l, slot, f);
  }
}

/* RFC 9000 19.15: every well-formed NEW_CONNECTION_ID frame goes to the pool
 * at once, because its packet is acknowledged and the peer never sends it
 * again; a malformed one latches ncid_malformed, a FRAME_ENCODING_ERROR. */
static void gather_one_ncid(wired_srvloop* l, wired_span frame) {
  ncid_frame f;
  if (!ncid_well_formed(ncid_decode(frame.p, frame.n, &f), &f)) {
    l->ncid_malformed = 1;
    return;
  }
  if (srvloop_mp_slot0(l) >= 0) {
    srvloop_ncid_add(l, 0, &f);
  }
}

int srvloop_gather_ncid(wired_srvloop* l, const u8* payload, usz len) {
  framewalk      it;
  framewalk_item fr;
  int            seen = 0;
  framewalk_init(&it, payload, len);
  while (framewalk_next(&it, &fr)) {
    if (frame_classify(fr.type) != FK_NEW_CONNECTION_ID) {
      continue;
    }
    seen = 1;
    gather_one_ncid(l, wired_span_of(fr.start, fr.remaining));
  }
  return seen;
}

void srvloop_own_retired(wired_srvloop* l, int slot, u64 seq) {
  srvloop_ids* o = &l->ids[slot];
  o->claimed     = u64_max(o->claimed, seq + 1);
  for (usz i = 0; i < o->own_n; i++) {
    o->retire_hit |= (u8)((o->own_seq[i] == seq) << i);
  }
}

/* RFC 9000 19.16; a truncated frame is ignored, and so is one that comes when
 * path ID 0 is gone (RFC 10069 4). */
static void gather_one_retire(wired_srvloop* l, wired_span frame) {
  u64 seq;
  if (retire_cid_decode(frame.p, frame.n, &seq) && srvloop_mp_slot0(l) >= 0) {
    srvloop_own_retired(l, 0, seq);
  }
}

int srvloop_gather_retire(wired_srvloop* l, const u8* payload, usz len) {
  framewalk      it;
  framewalk_item fr;
  int            seen = 0;
  framewalk_init(&it, payload, len);
  while (framewalk_next(&it, &fr)) {
    if (frame_classify(fr.type) != FK_RETIRE_CONNECTION_ID) {
      continue;
    }
    seen = 1;
    gather_one_retire(l, wired_span_of(fr.start, fr.remaining));
  }
  return seen;
}
