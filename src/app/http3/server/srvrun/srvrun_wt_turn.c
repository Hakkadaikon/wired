#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/bytes/util/bits.h"

/* Whose turn it is among the WT send slots: the stream that waited longest
 * first within a class, and a small share for the classes that wait
 * (RFC 9218 10, 10.1). */

/* The slot of mask, not 0, whose stream was served longest ago (counted in
 * slices of c, so the u32 may wrap); the lowest one on a tie. */
static usz srvrun_wt_oldest(const srvrun_conn* c, u64 mask) {
  usz o = bits_ctz64(mask);
  for (u64 b = mask; b; b &= b - 1) {
    usz i = bits_ctz64(b);
    if (c->wtx.slices - c->wtsend[i].served >
        c->wtx.slices - c->wtsend[o].served) {
      o = i;
    }
  }
  return o;
}

/* Every slot of mask gets its slice, the longest-waiting stream first: a
 * pass the window or the pacer cuts short goes on with the others next
 * time, not with the lowest slot again. */
int srvrun_pump_wt_class(const srvrun_step_ctx* ctx, srvrun_conn* c, u64 mask) {
  int sent = 0;
  while (mask) {
    usz i = srvrun_wt_oldest(c, mask);
    mask &= ~((u64)1 << i);
    sent |= srvrun_pump_one_wt(ctx, c, &c->wtsend[i]);
  }
  return sent;
}

/* w can send, and is first in its flow and class. */
static int srvrun_wt_may_go(
    const srvrun_conn* c, const srvrun_wtsend* w, u64 live) {
  return srvrun_wtsend_ready(c, w) && srvrun_wt_flow_ok(c, w, live);
}

/* The slots of any class whose stream may take the share. */
static u64 srvrun_wt_ready_mask(const srvrun_conn* c, u64 live) {
  u64 mask = 0;
  for (u64 b = live; b; b &= b - 1) {
    usz i = bits_ctz64(b);
    mask |= (u64)srvrun_wt_may_go(c, &c->wtsend[i], live) << i;
  }
  return mask;
}

/* The share is due (SRVRUN_WT_SHARE), and the connection credit has room
 * for the better classes too: scarce credit goes to the control streams
 * first (draft-ietf-moq-transport-22 3.1.3.1). */
static int srvrun_wt_share_due(const srvrun_conn* c) {
  return c->wtx.slices - c->wtx.shared >= SRVRUN_WT_SHARE &&
         c->acct_consumed + SRVRUN_WT_SHARE * srvrun_mps(c) <= c->conn_credit;
}

/* One slice for the longest-waiting stream of ready. */
static int srvrun_pump_wt_longest(
    const srvrun_step_ctx* ctx, srvrun_conn* c, u64 ready) {
  if (!ready ||
      !srvrun_pump_one_wt(ctx, c, &c->wtsend[srvrun_wt_oldest(c, ready)])) {
    return 0;
  }
  c->wtx.shared = c->wtx.slices;
  return 1;
}

/* When the share is due, one slice for the ready stream that waited
 * longest, whatever its class. */
int srvrun_pump_wt_share(const srvrun_step_ctx* ctx, srvrun_conn* c, u64 live) {
  if (!srvrun_wt_share_due(c)) {
    return 0;
  }
  return srvrun_pump_wt_longest(ctx, c, srvrun_wt_ready_mask(c, live));
}
