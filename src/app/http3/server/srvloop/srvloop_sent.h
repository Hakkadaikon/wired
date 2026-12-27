#ifndef WIRED_SRVLOOP_SRVLOOP_SENT_H
#define WIRED_SRVLOOP_SRVLOOP_SENT_H

#include "app/http3/server/srvloop/send.h"
#include "app/http3/server/srvloop/srvloop_wt.h"

/** @return the key of 1-RTT packet number pn on the current send slot. */
static inline u64 srvloop_tx_key(const wired_srvloop* l, u64 pn) {
  return pnkey_of(l->txp, pn);
}

/** @return the send path's next 1-RTT packet number, which is then used up. */
static inline u64 srvloop_take_pn(wired_srvloop* l) {
  return l->path[l->txp].tx_pn++;
}

/** @return the key of the next 1-RTT packet to be sent on slot. */
static inline u64 srvloop_next_key(const wired_srvloop* l, int slot) {
  return pnkey_of(slot, l->path[slot].tx_pn);
}

/** @return the client's connection ID the next 1-RTT packet carries (a view
 * into l). */
static inline wired_span srvloop_tx_dcid(const wired_srvloop* l) {
  const srvloop_path* p = &l->path[l->txp];
  return wired_span_of(p->cli_scid, p->cli_scid_len);
}

/** wired_srvloop_send_onertt, then record the sealed packet in the send
 * path's record (srvloop_path.sent, RFC 9002 A.5 OnPacketSent) at l->now_ms: in
 * flight when it is ack-eliciting or carries PADDING (RFC 9002 2), sized by the
 * whole sealed packet. A full record leaves the packet unrecorded.
 * @return wired_srvloop_send_onertt's result. */
int srvloop_send_onertt_rec(
    wired_srvloop*               l,
    wired_server*                s,
    const wired_srvloop_send_in* in,
    wired_obuf*                  out);

/** RFC 9000 13.2.3: the peer acknowledged the packets with keys [lo, hi];
 * every remembered ACK-carrying packet in it raises floor1 of the path that
 * ACK was for past the ACK's Largest Acknowledged. */
void srvloop_ackd_on_acked(wired_srvloop* l, u64 lo, u64 hi);

/** RFC 9000 19.3 / RFC 9002 A.7: the packet numbers below 32 that the ACK
 * frames of the opened payload pl acknowledge, as a bitmask (bit i = pn i).
 * Used for the Initial and Handshake spaces, whose boot flight numbers are
 * small (srvboot). */
u32 srvloop_acked_bits(wired_span pl);

/** RFC 9000 10.2.2: 1 if the opened payload pl carries a CONNECTION_CLOSE
 * (either variant, any level), its error code in *code for the close log. */
int srvloop_has_close(wired_span pl, u64* code);

/** Test-only: force the packet-number-skip RNG (RFC 9000 21.4) to fail,
 * so no number is ever skipped. The test harness entries set 1 at startup
 * to keep unit runs deterministic; skip tests set 0 for their own scope
 * and restore 1. Production never calls this. */
void srvloop_test_force_pn_skip_rng_fail(int v);

#endif
