#ifndef APP_MOQT_RUN_MOQTRUN_NGR_H
#define APP_MOQT_RUN_MOQTRUN_NGR_H

#include "common/platform/sys/syscall.h"

/* A request slot's NEW_GROUP_REQUEST state, beside moqtrun_types.h's. */

/** A NEW_GROUP_REQUEST the hub sent upstream in a REQUEST_UPDATE
 * (draft-18 10.2.13): outstanding while out and the track's Largest
 * Group is still group. */
typedef struct {
  /** That NEW_GROUP_REQUEST's value. */
  u64 val;
  /** The track's Largest Group when it went out (~0: none). */
  u64 group;
  /** 1 once one went out (val/group valid). */
  u8 out;
  /** 1 while pend waits for an answer or a tick to send it. */
  u8 has_pend;
  /** The highest value asked for with no room for another REQUEST_UPDATE
   * (moqtrun_upd_room), or whose send was refused; it covers the lower
   * ones. */
  u64 pend;
  /** The track's Largest Group when pend was stored (~0: none). */
  u64 pend_group;
} wired_moqtrun_ngr;

/** REQUEST_UPDATEs the hub leaves unanswered on one stream (the slot's
 * upd_out never passes it); a publisher's MAX_REQUEST_UPDATES can lower it
 * (moqtrun_upd_limit). */
#define MOQTRUN_UPD_OUT_MAX 4

#endif
