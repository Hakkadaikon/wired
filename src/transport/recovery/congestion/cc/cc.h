#ifndef CC_CC_H
#define CC_CC_H

#include "common/platform/sys/syscall.h"
#include "transport/recovery/congestion/cc/bbr.h"

/* RFC 9002 7: NewReno-style congestion control. Sizes in bytes. */

#define MAX_DATAGRAM ((u64)1200)
#define CC_MIN_WINDOW (2 * MAX_DATAGRAM)   /* kMinimumWindow */
#define CC_INIT_WINDOW (10 * MAX_DATAGRAM) /* kInitialWindow */

/* Window-growth algorithm (RFC 9002 7 NewReno, RFC 9438 CUBIC). Non-zero
 * and contiguous: 0 is "unset" in wired_srvrun_obs.cc_algo. */
#define CC_ALGO_CUBIC 1
#define CC_ALGO_BBR 2
#define CC_ALGO_NEWRENO 3

/* k_ms while CUBIC has no curve: from slow start until avoidance begins. */
#define CC_NO_CURVE (~(u64)0)

/** RFC 9002 7 congestion controller state: cwnd/ssthresh plus per-algorithm
 * fields for NewReno recovery tracking, CUBIC's epoch/window, and BBR's
 * phase machine and round accounting. */
typedef struct {
  u64 cwnd;
  u64 ssthresh;
  int in_recovery;
  u64 recovery_start; /* time the current recovery period began */
  int algo;           /* CC_ALGO_* */
  /** CUBIC: window at the last loss, or where the last slow start ended, in
   * segments. */
  u64 w_max_seg;
  u64 k_ms;     /* CUBIC: plateau offset for the epoch, or CC_NO_CURVE */
  u64 epoch_ms; /* CUBIC: when avoidance began, plus the limited time */
  /** CUBIC, RFC 9438 4.3: W_est in bytes -- what an AIMD (Reno-like) sender
   * would have reached since the last loss. cwnd is never left below it. */
  u64 w_est;
  u64 cwnd_prior; /* CUBIC: cwnd just before the last reduction (4.3) */
  /** CUBIC, RFC 9438 4.2: smoothed RTT in ms, set by the caller before each
   * cc_on_ack; the curve is read this far ahead. */
  u64 srtt_ms;
  /** Growth under one byte carried to the next ACK: cwnd's in congestion
   * avoidance (times cwnd) and W_est's (times 17 cwnd). */
  u64 grow_rem;
  u64 west_rem;
  /** RFC 9002 7.2 / B.2 max_datagram_size: the largest datagram the path is
   * known to carry (MAX_DATAGRAM until DPLPMTUD validates more). The unit
   * the window grows by; the initial and minimum windows stay at their
   * MAX_DATAGRAM multiples. */
  u64 mss;
  bbr bbr;            /* BBR: phase machine and estimators */
  u64 round_bytes;    /* BBR: bytes acked in the current sample round */
  u64 round_start_ms; /* BBR: when the current sample round began */
  /** RFC 9002 7.8: 1 while the sender left the window underutilized (set by
   * the caller after each send pass); Reno/Cubic do not grow then. */
  int app_limited;
  u64 limited_ms; /* when app_limited was last noted (cc_note_limited) */
} cc;

void cc_init(cc* c); /* NewReno */

/* Init with an explicit algorithm (CC_ALGO_*). */
void cc_init_algo(cc* c, int algo);

/* RFC 9002 7.2: the path's maximum datagram size changed (DPLPMTUD raised
 * or lowered it); never below MAX_DATAGRAM. */
void cc_set_mss(cc* c, u64 size);

/* RFC 9002 7.8: note after a send pass whether the window was left
 * underutilized. That time does not count on CUBIC's clock (RFC 9438 4.2),
 * or the first ACK after a quiet stretch would lift cwnd to where the curve
 * went without it. */
void cc_note_limited(cc* c, int limited, u64 now);

/* On ACK of `acked` bytes for a packet sent at time `sent_time`, observed at
 * `now`. Grows the window unless we are in recovery or app_limited; an ack of a
 * post-recovery packet exits recovery. CUBIC grows by
 * acked bytes below ssthresh (RFC 9438 4.10), then steps towards its curve
 * one srtt_ms ahead, by at most half the acked bytes (4.2). */
void cc_on_ack(cc* c, u64 acked, u64 sent_time, u64 now);

/* On detected loss of a packet sent at `sent_time`: enter recovery and halve
 * the window (never below kMinimumWindow), once per recovery period. BBR
 * keeps no period and is left alone (its model sizes cwnd). */
void cc_on_loss(cc* c, u64 sent_time, u64 now);

/* RFC 9002 B.5 InCongestionRecovery: a packet sent at `sent_time` was sent
 * at or before the current recovery period began (none after B.8). */
int cc_in_period(const cc* c, u64 sent_time);

/* Persistent congestion: collapse the window to kMinimumWindow and end the
 * recovery period (RFC 9002 B.8); a no-op under BBR. */
void cc_on_persistent(cc* c);

/* BBR housekeeping, once per step after acks: closes a sample round when at
 * least one rtprop has elapsed (feeding the delivery rate to the phase
 * machine), runs the drain handoff against the caller's in-flight bytes,
 * the PROBE_RTT entry/exit checks, and recomputes cwnd = cwnd_gain x BDP.
 * No-op for the other algorithms. */
void cc_bbr_tick(cc* c, u64 inflight_bytes, u64 now_ms);

/* Milliseconds to wait between paced sends: pacing_gain x BtlBw for BBR
 * (floored at 1ms once bandwidth is known), the srtt-derived interval
 * otherwise. */
u64 cc_pacing_ms(const cc* c, u64 srtt_ms, u64 mtu);

#endif
