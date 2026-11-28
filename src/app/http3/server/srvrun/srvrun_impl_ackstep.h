#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_ACKSTEP_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_ACKSTEP_H

/* Internal to srvrun: what one step's ACKs newly acknowledged
 * (srvrun_conn.ackstep), split out of srvrun_impl_srvrun.h for the
 * Halstead file cap. */

#include "common/platform/sys/syscall.h"

/** Per-step scratch of srvrun_feed_acks, filled per newly acked packet
 * (srvrun_ackstep_note) from the sent-packet record, or from a send
 * session's log for a packet the full record refused. */
typedef struct {
  /** Packets newly acked: RFC 9000 13.4.2.1's lower bound on the ECN count
   * increase. Only in-flight packets at or above mig.cc_from_pn count, so
   * the bound is lenient (ACK-only and pre-migration ones are left out). */
  u64 newly;
  /** The newest send time among them: RFC 9002 7.1.2's sent_time for the
   * CE congestion event. */
  u64 newest_ms;
  /** RFC 9002 B.5: the bytes that grow cwnd, those sent before the
   * recovery period left out. */
  u64 cc_bytes;
  /** The newest send time among those. */
  u64 cc_sent_ms;
} srvrun_ackstep;

#endif
