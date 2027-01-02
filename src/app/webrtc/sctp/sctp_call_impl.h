#ifndef WEBRTC_SCTP_SCTP_CALL_IMPL_H
#define WEBRTC_SCTP_SCTP_CALL_IMPL_H

/* Internal to sctp: the state of one API call with the packet under
 * construction, a received chunk, and small helpers. */

#include "app/webrtc/sctp/sctp.h"
#include "app/webrtc/sctp/sctp_const_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

/* One API call. */
typedef struct {
  sctp*          s;
  const sctp_io* io;
  u64            now;
  int            outer; /* not from a callback */
  int            data;  /* the packet carried DATA or FORWARD TSN */
  int            sum;   /* SCTP_SUM_* */
  u32            tag;   /* its Verification Tag, 0 = the peer's */
  usz            n;
  u8             buf[SCTP_MTU];
} sctp_call;

/* One received chunk. raw is the chunk without padding. */
typedef struct {
  u8         type;
  u8         flags;
  wired_span raw;
  wired_span body;
} sctp_chunk;

/* Serial number arithmetic (1.6): a before b. */
static inline int sctp_tsn_lt(u32 a, u32 b) { return (i32)(a - b) < 0; }
static inline int sctp_tsn_le(u32 a, u32 b) { return (i32)(a - b) <= 0; }
static inline int sctp_ssn_le(u16 a, u16 b) {
  return (u16)((u16)(b - a) & 0x8000) == 0;
}

static inline usz sctp_pad4(usz n) { return (n + 3) & ~(usz)3; }

/* A DATA chunk on the wire: what cwnd, pba and flight count (7.2). */
static inline u32 sctp_wire(const sctp_txent* e) {
  return (u32)(SCTP_DATA_HDR + sctp_pad4(e->len));
}

static inline sctp_txent* sctp_tx_at(sctp* s, u32 i) {
  return &s->txq[i % SCTP_TX_CHUNKS];
}

static inline int sctp_in(const sctp* s, u32 states) {
  return (states >> s->state & 1) != 0;
}

static inline void sctp_arm(sctp_call* c, int timer, u64 ms) {
  c->s->tm[timer] = c->now + ms;
}

#endif
