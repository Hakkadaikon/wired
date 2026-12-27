#ifndef WIRED_SRVLOOP_SRVLOOP_PATH_H
#define WIRED_SRVLOOP_SRVLOOP_PATH_H

#include "common/platform/sys/syscall.h"
#include "transport/conn/path/mpath/pnkey.h"
#include "transport/conn/pnspace/pnspaces/recv_spaces.h"
#include "transport/recovery/detect/recovery/ackpolicy.h"
#include "transport/recovery/rtx/sentmeta/record.h"

/** Sent packets carrying an ACK frame remembered for RFC 9000 13.2.3's
 * range pruning (srvloop_path.ackd_pn1); the oldest is overwritten. */
#define WIRED_SRVLOOP_ACKD 8

/** RFC 9000 21.4 optimistic-ACK defense: purposely skipped 1-RTT packet
 * numbers each path remembers (srvloop_path.pn_skipped1). The ring
 * holds the last 8 skipped numbers -- at the mean skip distance (~257,
 * srvloop_pn_skip_arm) roughly the last ~2000 numbers sent. When it
 * wraps, the overwritten number simply stops being checked: an ACK
 * covering it is accepted, so a wrap can never cause a false violation. */
#define WIRED_SRVLOOP_PN_SKIPS 8

/** Largest arm offset: the next skip lands 1..this (9 random bits + 1)
 * numbers past the next unsent number. Re-armed right after a skip, the
 * distance between two skipped numbers is uniform 2..this + 1 (2..513,
 * mean ~257) -- the number right after a skipped one always exists, every
 * later one can be the next skipped one, so no safe zone the peer could
 * ACK optimistically with zero risk (RFC 9000 21.4); see
 * srvloop_pn_skip_arm (srvloop_sent.c). */
#define WIRED_SRVLOOP_PN_GAP_MAX 512

/** RFC 9000 13.2.4 / 13.2.7: after this many 1-RTT packets in a row with no
 * ack-eliciting frame, the next bare ACK carries a PING so the peer
 * acknowledges them (the value quic-go uses, maxNonAckElicitingAcks). */
#define WIRED_SRVLOOP_ELICIT_EVERY 19

/** The slot an ACK frame is for: RFC 9000 19.3's frame names no path, so it
 * is path ID 0's (RFC 10069 4.1), which has slot 0. */
#define SRVLOOP_ACK_SLOT 0

/** What one path of a connection keeps about its packets (RFC 10069 1:
 * every path has its own packet number space). Numbers are plain ones where
 * they can only be this path's; members holding keys (pnkey.h) say so. The
 * order follows the grouping, not the padding. */
// NOLINTNEXTLINE(clang-analyzer-optin.performance.Padding)
typedef struct {
  u32 path_id;      /**< the path ID (RFC 10069 3); 0 without multipath */
  u8  cli_scid[20]; /**< the client's connection ID in use: the DCID the
                     * server writes (its source ID until it issues more) */
  u8  cli_scid_len; /**< cli_scid length in octets */
  u64 tx_pn;        /**< next packet number for sealed 1-RTT output */
  /** RFC 9000 21.4: 1-RTT packet numbers skipped on purpose (stored as
   * 1 + pn, 0 = free) -- an ACK covering one acknowledges a packet never
   * sent, a PROTOCOL_VIOLATION (srvloop_validate.c). The skip fires in
   * srvloop_sent.c after a recorded send; the oldest slot is overwritten. */
  u64 pn_skipped1[WIRED_SRVLOOP_PN_SKIPS];
  /** The pn_skipped1 slot the next skip overwrites. */
  u8 pn_skip_next;
  /** The tx_pn at or above which the next skip fires; 0 = not armed
   * (re-armed from the RNG at the next recorded send, RFC 9000 21.4). */
  u64 pn_skip_at;
  u64 app_rx_pn; /**< last received 1-RTT packet number, to acknowledge */
  /** Largest 1-RTT packet number received, valid with app_rx_seen: the
   * baseline for recovering a truncated pn (RFC 9000 A.3). */
  u64 app_rx_hi;
  /** 1 once a 1-RTT packet has been received (app_rx_pn valid). */
  int app_rx_seen;
  /** RFC 9000 9.3: largest application packet number (0-RTT or 1-RTT) that
   * carried a non-probing frame, valid with np_seen. */
  u64 np_hi;
  /** 1 once np_hi holds a received packet number. */
  int np_seen;
  /** RFC 9000 12.3/13.2.1/13.2.2/19.3: the received-pn window of each packet
   * number space (pnspaces_recv, indexed by PNS_APP/PNS_HANDSHAKE,
   * transport/conn/lifecycle/conn/pnspace.h; Initial is srvboot's). The
   * handshake runs on slot 0 only, so the Handshake window of the other
   * slots stays empty. */
  pnspaces_recv ack_recv;
  /** Whether and when this path's 1-RTT space owes an ACK. */
  ackpolicy app_ack_policy;
  /** RFC 9002 A.1: every 1-RTT packet sealed through
   * srvloop_send_onertt_rec (key, now_ms, ack-eliciting, size), until the
   * peer acknowledges it or it is declared lost. total_in_flight counts the
   * in-flight ones (RFC 9002 2), less a STREAM slice's own bytes, which the
   * driving loop's send sessions count instead (sentmeta_uncount). */
  sentmeta sent;
  /** RFC 9002 5.1/5.3: the Largest Acknowledged of the step's ACK frame
   * with the largest Largest Acknowledged -- the one frame an RTT sample
   * may come from (also the highest ack_hi). Valid while ack_n > 0. */
  u64 largest;
  /** That frame's ACK Delay field, in units of 2^ack_delay_exponent us. */
  u64 delay_raw;
  /** RFC 9000 13.2.1: 1 when the packet just numbered (app_rx_pn) skipped
   * at least one packet number past the largest received before it. */
  u8 rx_gap;
  /** RFC 9000 13.2.1: 1 while the datagram being stepped was ECN-CE marked
   * (wired_srvloop_ecn_note). */
  u8 rx_ce;
  /** RFC 9000 13.2.3: 1 + the key of a recent packet that carried an ACK
   * frame for this path, 0 = free. The packet may have left on another
   * path. */
  u64 ackd_pn1[WIRED_SRVLOOP_ACKD];
  /** Each remembered ACK frame's Largest Acknowledged. */
  u64 ackd_largest[WIRED_SRVLOOP_ACKD];
  /** The ackd slot the next ACK-carrying packet overwrites. */
  u8 ackd_next;
  /** RFC 9000 13.2.3: 1 + the largest Largest Acknowledged of our ACK
   * frames the peer has acknowledged (0 = none) -- packets below it no
   * longer need reporting. */
  u64 floor1;
  /** RFC 9002 A.8 time_of_last_ack_eliciting_packet for the 1-RTT space:
   * now_ms of the latest ack-eliciting srvloop_send_onertt_rec. */
  u64 last_elicit_ms;
  /** RFC 9002 7.5: PTO probe packets still allowed past the congestion
   * window and pacing; each ack-eliciting send uses one. 0 outside a PTO. */
  u8 probe_n;
  /** RFC 9000 13.2.4 / 13.2.7: 1-RTT packets sent since the last ack-eliciting
   * one (srvloop_ack_ping reads it). */
  u32 nonelicit_n;
  /** RFC 9002 A.8/A.9 pto_count of the 1-RTT space: probes fired since the
   * last newly acknowledged packet; scales the PTO backoff. */
  int pto_count;
  /** ACK ranges (RFC 9000 19.3) for this path seen in payloads opened this
   * step, as keys, reset at the start of every wired_srvloop_step; overflow
   * past the cap is dropped. 32 matches ack_decode's own max range count
   * (ack.h), so a single ACK frame's ranges are never truncated here before
   * the caller (multiple per-stream send sessions, each keyed by packet)
   * gets to consume them. */
  u64 ack_lo[32];
  /** Range highs, parallel with ack_lo; ack_hi[0] is from the frame's
   * largest. */
  u64 ack_hi[32];
  usz ack_n; /**< ranges recorded this step */
  /** RFC 9000 19.3.2: the ECN counts of the type-0x03 ACK with the largest
   * acknowledged packet number opened this step (13.4.2.1: a reordered
   * older ACK must not overwrite them), reset with ack_n. ecn_ack_seen == 0
   * with ack_n > 0 means this step's ACKs carried no ECN feedback -- the
   * caller's ECN validation (RFC 9000 13.4.2) consumes both cases. These
   * are the PEER's counts about packets WE sent; the ecn_ect0/ect1/ce
   * members below are the opposite direction (our own receive-side
   * running totals reported back in our ACKs). */
  u8  ecn_ack_seen;    /**< 1 once a type-0x03 ACK was opened this step */
  u64 ecn_ack_largest; /**< largest acknowledged pn of the ACK latched */
  u64 ecn_ack_ect0;    /**< its cumulative ECT(0) count */
  u64 ecn_ack_ect1;    /**< its cumulative ECT(1) count */
  u64 ecn_ack_ce;      /**< its cumulative ECN-CE count */
  /** RFC 9000 13.4 / 19.3.2: this path's cumulative count of
   * received datagrams marked ECT(0)/ECT(1)/CE (RFC 3168), monotonically
   * increasing across the path's whole lifetime -- an ACK frame reports
   * this running total, not one step's delta (see app_ack_encode_ranges in
   * respond_app.c). Advanced by wired_srvloop_ecn_note with rx_ecn, once per
   * successfully processed (opened, non-duplicate) application-space packet
   * (RFC 9000 13.4.1 / 21.10). 0 for all three until any ECN-marked
   * packet is processed. */
  u64 ecn_ect0;
  /** ECT(1) running total (same lifecycle as ecn_ect0's doc above). */
  u64 ecn_ect1;
  /** CE running total (same lifecycle as ecn_ect0's doc above). */
  u64 ecn_ce;
} srvloop_path;

#endif
