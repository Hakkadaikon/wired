#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"
#include "common/bytes/util/num.h"
#include "common/diag/error/error.h"
#include "transport/packet/frame/frame/mpfr.h"

/* RFC 10069 4.1: PATH_ACK names the path it is for; 2.3: an ACK frame is for
 * path ID 0. */
static usz mp_ack_decode(const framewalk_item* fr, u64* id, ack_frame* f) {
  *id = 0;
  return frame_classify(fr->type) == FK_PATH_ACK
             ? mpfr_ack_decode(fr->start, fr->remaining, id, f)
             : ack_decode(fr->start, fr->remaining, f);
}

int srvloop_mp_ack_read(
    const wired_srvloop* l, const framewalk_item* fr, ack_frame* f) {
  u64 id;
  if (!mp_ack_decode(fr, &id, f)) {
    return MPATH_GONE;
  }
  return l->mp_on ? mpath_find(l->mp, id) : 0;
}

/* Keep the first error of the step. */
static void mp_refuse(wired_srvloop* l) {
  l->ncid_err = l->ncid_err ? l->ncid_err : ERR_PROTOCOL_VIOLATION;
}

/* There is a path in slot, and it is not abandoned. */
static int mp_open(const wired_srvloop* l, int slot) {
  return slot >= 0 && l->mp->slot[slot].st != MPATH_RETAINED;
}

/* The slot of the path a frame names, below 0 when the frame has no further
 * effect: the path is finished, or its ID is above the limit (RFC 10069 4,
 * 4.7: PROTOCOL_VIOLATION). */
static int mp_slot(wired_srvloop* l, u64 path_id) {
  int slot = mpath_find(l->mp, path_id);
  if (slot == MPATH_OVER) {
    mp_refuse(l);
  }
  return mp_open(l, slot) ? slot : MPATH_GONE;
}

int srvloop_mp_slot0(wired_srvloop* l) { return l->mp_on ? mp_slot(l, 0) : 0; }

/* RFC 10069 4.4. A malformed frame never gets here (srvloop_validate.c). */
static void mp_ncid(wired_srvloop* l, const framewalk_item* fr) {
  ncid_frame f;
  u64        id   = 0;
  usz        n    = mpfr_ncid_decode(fr->start, fr->remaining, &id, &f);
  int        slot = mp_slot(l, id);
  if (n && slot >= 0) {
    srvloop_ncid_add(l, slot, &f);
  }
}

/* RFC 10069 4.5, 4.7: what the frame says about the IDs we issued. */
static void mp_own_ids(wired_srvloop* l, int slot, const mpfr_pair* f) {
  if (f->type == MPFR_PATH_RETIRE_CONNECTION_ID) {
    srvloop_own_retired(l, slot, f->v[1]);
  }
  if (f->type == MPFR_PATH_CIDS_BLOCKED) {
    l->ids[slot].claimed = u64_max(l->ids[slot].claimed, f->v[1]);
  }
}

/* RFC 10069 4.6: a limit below the client's transport parameter or above
 * 2^32 - 1 is a PROTOCOL_VIOLATION. */
static void mp_max(wired_srvloop* l, u64 v) {
  if (!mpath_peer_max(l->mp, v)) {
    mp_refuse(l);
  }
}

/* RFC 10069 4.2: any error code is good; the owner answers after the step. */
static void mp_abandon(wired_srvloop* l, u64 path_id) {
  if (mpath_peer_abandon(l->mp, path_id, l->now_ms) == MPATH_OVER) {
    mp_refuse(l);
  }
}

/* RFC 10069 4.3: the client's status of a path. */
static void mp_status(wired_srvloop* l, int slot, const mpfr_pair* f) {
  if (f->type == MPFR_PATH_STATUS_BACKUP ||
      f->type == MPFR_PATH_STATUS_AVAILABLE) {
    (void)mpath_peer_status(
        l->mp, slot, f->v[1], f->type == MPFR_PATH_STATUS_BACKUP);
  }
}

/* A frame that names a path in f->v[0]. */
static void mp_path(wired_srvloop* l, const mpfr_pair* f) {
  int slot;
  if (f->type == MPFR_PATH_ABANDON) {
    mp_abandon(l, f->v[0]);
    return;
  }
  slot = mp_slot(l, f->v[0]);
  if (slot >= 0) {
    mp_own_ids(l, slot, f);
    mp_status(l, slot, f);
  }
}

static void mp_pair(wired_srvloop* l, const framewalk_item* fr) {
  mpfr_pair f = {0};
  (void)mpfr_pair_decode(fr->start, fr->remaining, &f);
  if (f.type == MPFR_MAX_PATH_ID) {
    mp_max(l, f.v[0]);
    return;
  }
  mp_path(l, &f);
}

static void mp_one(wired_srvloop* l, const framewalk_item* fr) {
  frame_kind k = frame_classify(fr->type);
  if (k == FK_PATH_NEW_CONNECTION_ID) {
    mp_ncid(l, fr);
  } else if (k > FK_PATH_ACK) {
    mp_pair(l, fr);
  }
}

int srvloop_gather_mp(wired_srvloop* l, const u8* payload, usz len) {
  framewalk      it;
  framewalk_item fr;
  int            seen = 0;
  framewalk_init(&it, payload, len);
  while (framewalk_next(&it, &fr)) {
    seen |= frame_classify(fr.type) > FK_PATH_ACK;
    mp_one(l, &fr);
  }
  return seen;
}
