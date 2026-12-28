#ifndef WIRED_SRVLOOP_SRVLOOP_ACKST_H
#define WIRED_SRVLOOP_SRVLOOP_ACKST_H

#include "common/platform/sys/syscall.h"
#include "transport/recovery/detect/recovery/ackpolicy.h"

/** The ACK and recovery state every path of a connection shares; each
 * path's own is in srvloop_path. */
typedef struct {
  ackpolicy hs_ack_policy; /**< Handshake space's delayed-ACK timer */
  /** When 1, respond.c's bare-ACK packet (emit_ack_only) is suppressed for
   * the current step: the driving loop (srvrun.c) piggybacks the pending
   * App-space ACK onto the response slice it is about to send, or flushes
   * it itself at step end if no slice went out. A caller that never sets
   * it (0, every plain srvloop user) keeps the original behavior. */
  u8 ack_defer;
  /** The slots whose acknowledgement the last wired_srvloop_ack_peek wrote,
   * one bit each; wired_srvloop_ack_mark_sent clears what those owe. */
  u8 ack_slots;
  /** The slot whose acknowledgement comes first in the next packet: the one
   * after the last that went out, so that one which found no room is not put
   * off again and again. */
  u8 ack_first;
  /** One bit per path whose acknowledgement leaves on that path only. */
  u8 ack_own;
  /** ack_first once the last wired_srvloop_ack_peek is sent. */
  u8 ack_next;
  /** RFC 9000 10.1: now_ms of the first ack-eliciting 1-RTT send since the
   * last receive (0 = none yet); the idle timer restarts here. srvloop only
   * sets it: srvrun owns clearing it on receipt (srvrun_serve_slot), so a
   * driver without srvrun must clear it itself. */
  u64 idle_tx_ms;
  /** RFC 9000 19.20 / RFC 9002 6.2: earliest now_ms a Handshake probe may
   * draw the cached confirmation (confirm_frames) again, paced like a probe
   * (srvrun_reconfirm_on_hs_probe); 0 lets the first one go at once. */
  u64 reconfirm_at_ms;
  /** RFC 9000 13.3: 1 + the key of the latest 1-RTT packet that
   * carried HANDSHAKE_DONE; 0 once acknowledged (or never sent), which
   * ends the replays (srvrun_reconfirm_on_acks). */
  u64 hs_done_pn1;
  /** RFC 9002 6.2.1: HANDSHAKE_DONE re-sends since the last send that was
   * acknowledged; doubles the wait to the next one (reconfirm_at_ms). */
  int reconfirm_n;
  /** RFC 9000 21.9: stream bytes received for the first time -- past a
   * stream's highest offset or filling a gap below it (srvloop_rxgap.h);
   * a duplicate adds nothing. */
  u64 rx_fresh;
} srvloop_ackst;

#endif
