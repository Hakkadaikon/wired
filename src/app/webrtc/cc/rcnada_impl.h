#ifndef APP_WEBRTC_CC_RCNADA_IMPL_H
#define APP_WEBRTC_CC_RCNADA_IMPL_H

#include "app/webrtc/cc/rcnada.h"

/* Shared by rcnada.c, which measures, and rcnada_rate.c, which decides. */

/** A queue below this is none: QEPS of RFC 8698 Table 2, ms. */
#define RCNADA_QEPS 10

/** Take what was lost and the delay since the last report into account.
 * Losses within rtt_ms are one event. */
void rcnada_loss(rcnada* c, u64 now_ms, u32 rtt_ms);

/** loss_int: the mean loss interval in packets, 0 = nothing was lost yet. */
u64 rcnada_interval(const rcnada* c);

#endif
