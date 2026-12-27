#ifndef CC_PACING_H
#define CC_PACING_H

#include "common/platform/sys/syscall.h"

/* RFC 9002 7.7: inter-packet interval to smooth bursts.
 * interval = (srtt * packet_size / cwnd) / N with N = 5/4, in srtt's unit. */

/* 0 when cwnd is 0 (nothing in flight, send immediately). */
u64 pacing_interval(u64 srtt, u64 cwnd, u64 packet_size);

#endif
