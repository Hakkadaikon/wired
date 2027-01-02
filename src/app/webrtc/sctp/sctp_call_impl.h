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
  int            acked; /* the packet carried a SACK */
  int            sum;   /* SCTP_SUM_* */
  u32            tag;   /* its Verification Tag, 0 = the peer's */
  usz            n;
  usz            cap; /* most the packet may grow to */
  u8             buf[SCTP_PKT_MAX];
} sctp_call;

/* One received chunk. raw is the chunk without padding. */
typedef struct {
  u8         type;
  u8         flags;
  wired_span raw;
  wired_span body;
} sctp_chunk;

/* n more in this span of time, unless most is reached already. */
static inline int sctp_quota_take(sctp_quota* q, u64 now, u32 n, u32 most) {
  if (now - q->from >= SCTP_QUOTA_SPAN) {
    *q = (sctp_quota){now, 0};
  }
  if (q->n >= most) {
    return 0;
  }
  q->n += n;
  return 1;
}

/* Serial number arithmetic (1.6): a before b. */
static inline int sctp_tsn_lt(u32 a, u32 b) { return (i32)(a - b) < 0; }
static inline int sctp_tsn_le(u32 a, u32 b) { return (i32)(a - b) <= 0; }

/* Message a against message b of a stream: negative when before, 0 when the
 * same. 16 bits count with DATA, 32 with I-DATA (RFC 8260 2.1). */
static inline i32 sctp_mid_cmp(const sctp* s, u32 a, u32 b) {
  return (i32)(s->idata ? a - b : (a - b) << 16);
}

static inline usz sctp_pad4(usz n) { return (n + 3) & ~(usz)3; }

/* The header of a DATA or I-DATA chunk. */
static inline u32 sctp_dhdr(const sctp* s) {
  return s->idata ? SCTP_IDATA_HDR : SCTP_DATA_HDR;
}

/* A DATA chunk on the wire: what cwnd, pba and flight count (7.2). */
static inline u32 sctp_wire(const sctp* s, const sctp_txent* e) {
  return (u32)(sctp_dhdr(s) + sctp_pad4(e->len));
}

/* The path's PMDCS: a packet less its header. */
static inline u32 sctp_pmdcs(const sctp* s) { return s->plpmtu - SCTP_HDR; }

/* Chunk i of those sent, tx_una .. tx_nxt. */
static inline sctp_txent* sctp_tx_at(sctp* s, u32 i) {
  return &s->txq[s->tx_ord[i % SCTP_TX_CHUNKS]];
}

static inline int sctp_in(const sctp* s, u32 states) {
  return (states >> s->state & 1) != 0;
}

static inline void sctp_arm(sctp_call* c, int timer, u64 ms) {
  c->s->tm[timer] = c->now + ms;
}

#endif
