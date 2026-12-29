#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_MP_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_MP_H

/* Internal to srvrun: what a connection keeps for each of its paths. */

#include "app/http3/server/srvrun/srvrun_impl_ackstep.h"
#include "app/http3/server/srvrun/srvrun_impl_cid.h"
#include "app/http3/server/srvrun/srvrun_impl_protos1.h"
#include "transport/recovery/detect/recovery/rtt.h"

/* One loss batch's extent: the newest lost send time (cc_on_loss's
 * recovery-period key, RFC 9002 7.3.1) and the oldest/newest lost packet
 * (RFC 9002 7.6.2's persistent congestion period). pn order is send order,
 * so lo_pn is the oldest_ms packet and hi_pn the newest_ms one. */
typedef struct {
  u64 newest_ms, oldest_ms, lo_pn, hi_pn;
  usz big; /* RFC 8899 4.3 black hole evidence (srvrun_pmtu_big_lost) */
} srvrun_loss_span;

#define SRVRUN_LOSS_SPAN0 ((srvrun_loss_span){0, ~(u64)0, ~(u64)0, 0, 0})

/** One path of a connection (RFC 10069 5): congestion control, RTT, loss
 * timer, pacer, path MTU and address. Its packet numbers are in the
 * srvloop_path with the same index. All zero is not a valid start
 * (srvrun_pth_init). Members that hold packet numbers hold keys (pnkey.h).
 * The order follows the grouping, not the padding. */
// NOLINTNEXTLINE(clang-analyzer-optin.performance.Padding)
typedef struct {
  /** Congestion window gating what is sent on the path. */
  cc cc;
  /** Slow-start exit detector (RFC 9406). */
  hystart hs;
  /** RFC 9000 13.4.2 ECN validation of the ACK feedback about the path:
   * every packet leaves ECT(0)-marked (wired_udp_ect0_enable on the listen
   * socket), so a valid ACK-ECN report's CE increase feeds the congestion
   * controller (RFC 9002 8.1) and an inconsistent or absent report disables
   * ECN consumption (srvrun_feed_ecn). {0} fixtures leave it disabled. */
  ecn_track ecn;
  /** This step's newly acked packets, reset by srvrun_feed_acks. */
  srvrun_ackstep ackstep;
  /** STREAM bytes in flight on the path, so that the per-slice gates do not
   * walk every resp[]/wtsend slot: resynced from the send sessions once per
   * step and pump pass (srvrun_acct_resync) and adjusted around each slice
   * attempt (srvrun_pump_one/_wt), so drift cannot outlive a step. The sum
   * over the paths is srvrun_inflight_bytes_all. */
  usz acct_inflight;
  /** RFC 9002 6.1.1: the highest number the client acknowledged of this
   * path's packets (monotone). The packet threshold is checked against this,
   * not against a stream's own newest ACK: the streams share the numbers, so
   * one whose ACK lags would read its siblings' progress as reordering and
   * requeue slices that were never lost. */
  u64 largest_acked;
  /** RFC 9002 5: the RTT estimator (us) behind the PTO
   * (srvrun_pto_deadline_ms). */
  rtt rtt;
  /** Smoothed RTT in ms, for the pacer; 0 before the first sample. */
  u64 srtt_ms;
  /** RFC 9002 5.2/7.6.2: the newest RTT sample (ms), which min_rtt is reset
   * to on persistent congestion. */
  u64 latest_rtt_ms;
  /** The next number to be sent when the first sample was taken: a packet
   * below it was sent before any sample, so it cannot start a persistent
   * congestion period (RFC 9002 7.6.2). */
  u64 rtt_from_pn;
  /** RFC 9002 A.10 loss_time, us: when the earliest packet below the
   * largest acknowledged that is not yet lost would pass the time
   * threshold (srvrun_rec_detect); 0 = the loss timer is not armed. */
  u64 loss_time_us;
  /** Pacing: earliest time to send again. */
  u64 next_send_ms;
  /** RFC 9002 7.7 pacer token bucket for the sub-poll-tick regime
   * (srvrun_pace_within_poll_tick): bytes sendable right now, refilled at
   * 1.25 * cwnd / srtt per elapsed ms (srvrun_pace_refill per pump pass,
   * srvrun_dg_refill_held per ring datagram) and capped at
   * srvrun_pace_cap, charged per sent slice and ring datagram. Idle
   * until the first RTT sample (srtt_ms == 0: unpaced, like next_send_ms).
   */
  u64 pace_tokens;
  /** Bytes sent beyond the bucket (a slice is admitted while any token is
   * left, RFC 9002 7.7): stream data waits until pace_tokens is above it,
   * so an overdraft is repaid instead of forgotten at the next wake. Kept
   * apart from the tokens because a DATAGRAM does not wait for all of it. */
  u64 pace_debt;
  /** Monotonic ms of the last token refill. */
  u64 pace_refill_ms;
#ifdef SRVRUN_PACE_FINE
  /** The same, monotonic us (the variant "fine" of bench/pace). */
  u64 pace_refill_us;
#endif
  /** 1 if the pacer's last charge was a DATAGRAM: the next one waits for
   * tokens toward pace_debt too (srvrun_dg_need), so a backlog of them
   * cannot starve the streams (RFC 9221 5.1). */
  u8 pace_dg_last;
  /** 1 once the client acknowledged a packet of this path: largest_acked 0
   * alone may also mean that nothing was. */
  u8 any_acked;
  /** RFC 10069 5.7: 1 while the path does not answer and another one is open
   * (srvrun_mp_note_pto): no data is sent on it, only the PINGs of its probe
   * timer. The first ACK for one of its packets ends it. */
  u8 skipped;
  /** RFC 9002 7: slices that left the path for another one while it was
   * skipped. They stay in flight here until an ACK of the path names them or
   * shows them lost (srvrun_mp_away_reap): how many there are, */
  usz away_n;
  /** their STREAM bytes, */
  usz away_bytes;
  /** and their packets; without meaning while away_n is 0. */
  srvrun_loss_span away;
  /** RFC 8899 DPLPMTUD: the search state, giving pmtu_mps the Maximum
   * Packet Size to fill instead of a fixed guess. */
  pmtu pmtu;
  /** RFC 8899: the outstanding probe, which no send session logs. At most
   * one is out at a time (5.1.3: PROBED_SIZE is a single value);
   * SRVRUN_PMTU_NO_PROBE = none. */
  u64 pmtu_probe_pn;
  /** Its size. */
  usz pmtu_probe_size;
  /** When it was sent. */
  u64 pmtu_probe_sent_ms;
  /** RFC 9000 5.1.1/9.4: migration bookkeeping. */
  srvrun_mig mig;
  /** RFC 9000 8.2/9: path validation -- the last validated address, two
   * outstanding challenges and a gated preferred target (srvrun_path_*). */
  pathsel path;
  /** RFC 9000 5.1/9.5: the client's connection IDs, one bound per address. */
  peercid pcid;
  /** RFC 9000 9.5: the server connection ID the client's last opened 1-RTT
   * packet carried; a migration that keeps it may keep the peer's ID. */
  u8 rx_dcid[WIRED_MAX_CID_LEN];
  /** The client's address packets are sent to. */
  sockaddr peer;
  /** RFC 9000 9.6.2: the local socket they leave through -- the primary
   * listen fd normally, the preferred-address fd once that path validated
   * (srvrun_path_move). 0 only on test-fabricated slots, read as
   * "primary". */
  i64 tx_fd;
} srvrun_pth;

#endif
