#ifndef APP_WEBRTC_CC_RCSENT_H
#define APP_WEBRTC_CC_RCSENT_H

#include "common/platform/sys/syscall.h"

/** @file
 * When each RTP packet of a stream went out, for the feedback that names it
 * by its sequence number (RFC 8888 3). */

/** Packets remembered per stream, a power of two: 1 s at 256 packets per
 * second, several times what lies between a packet and its report. */
#define RCSENT_LOG 256

/** state of an entry. */
enum {
  RCSENT_NONE,   /**< empty */
  RCSENT_AWAY,   /**< sent, not reported */
  RCSENT_MISSED, /**< reported missing: it may have been overtaken */
  RCSENT_LATE,   /**< still missing one sweep later */
  RCSENT_LOST,   /**< and two */
  RCSENT_GOT,    /**< reported received */
};

/** One packet. */
typedef struct {
  u32 ms;    /**< when it left, the low 32 bits of the clock */
  u16 seq;   /**< its number */
  u16 len;   /**< its octets */
  u8  state; /**< RCSENT_* */
  u8  again; /**< sent more than once: no telling which copy arrived */
} rcsent_ent;

/** One stream. */
typedef struct {
  rcsent_ent ent[RCSENT_LOG]; /**< packet seq in entry seq % RCSENT_LOG */
} rcsent;

/** Packet seq leaves now, maybe not for the first time. */
void rcsent_put(rcsent* s, u64 now_ms, u16 seq, usz len);

/** What is known of packet seq; 0 when it was never sent (RFC 8888 3.1: such
 * a report is not used) or is too long ago. */
rcsent_ent* rcsent_get(rcsent* s, u16 seq);

/** Count the packets that stay missing: reported so, and not received for
 * two calls since. Each counts once. */
u32 rcsent_sweep(rcsent* s);

/** When the packet of e left, on the 64-bit clock. */
u64 rcsent_when(const rcsent_ent* e, u64 now_ms);

#endif
