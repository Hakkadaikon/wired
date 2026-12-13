#ifndef TRANSPORT_QMUX_MON_QXMON_H
#define TRANSPORT_QMUX_MON_QXMON_H

/* QMux abuse monitor (draft-ietf-quic-qmux-02 12.2): counts the traffic
 * patterns that cost the receiver more than they move (small records,
 * PADDING, QX_PING requests, tiny flow-control increments) in fixed
 * windows. Each counter trips one past its limit; the caller then closes
 * with PROTOCOL_VIOLATION. */

#include "common/platform/sys/syscall.h"

/* A record whose Size is below this counts as small. */
#define QXMON_SMALL_REC_BYTES 16
/* Small records allowed per 1 s window. */
#define QXMON_SMALL_REC_PER_S 1000
/* PADDING bytes allowed per 1 s window. */
#define QXMON_PADDING_PER_S 65536
/* QX_PING requests allowed per 10 s window. */
#define QXMON_PING_PER_10S 100
/* A MAX_DATA/MAX_STREAM_DATA raise below this counts as tiny. */
#define QXMON_TINY_CREDIT_BYTES 1024
/* Tiny raises allowed per 1 s window. */
#define QXMON_TINY_CREDIT_PER_S 1000

/* One fixed window: count events since start_ms. */
typedef struct {
  u64 start_ms;
  u64 count;
} qxmon_win;

/* Monitor state; zero-initialize before use. */
typedef struct {
  qxmon_win rec;
  qxmon_win pad;
  qxmon_win ping;
  qxmon_win credit;
} qxmon;

/* Each returns 1 while within its limit, 0 once exceeded. */

/* A record of size bytes was received. */
int qxmon_record(qxmon* m, usz size, u64 now_ms);
/* n PADDING bytes were received. */
int qxmon_padding(qxmon* m, usz n, u64 now_ms);
/* A QX_PING request was received. */
int qxmon_ping(qxmon* m, u64 now_ms);
/* A MAX_DATA/MAX_STREAM_DATA raised a limit by increment. */
int qxmon_credit(qxmon* m, u64 increment, u64 now_ms);

#endif
