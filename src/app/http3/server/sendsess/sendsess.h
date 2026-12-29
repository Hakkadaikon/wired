#ifndef WIRED_SENDSESS_SENDSESS_H
#define WIRED_SENDSESS_SENDSESS_H

#include "app/http3/server/sendq/sendq.h"
#include "transport/conn/path/mpath/pnkey.h"

/** @file
 * One in-flight multi-packet response: a sendq of unsent slices, a log of
 * sent-but-unacknowledged slices keyed by packet number, and a requeue of
 * slices that must be retransmitted (RFC 9002 6: acknowledgement-driven
 * delivery). Pure bookkeeping — sealing and sending stay with the caller.
 *
 * Every packet number here is a packet key (pnkey.h): the slices of one
 * stream may leave on several paths, each with its own numbers. */

/** Slices tracked at once (in flight or awaiting requeue). Sized past one
 * full BDP for quic-interop-runner's simulated link (10Mbps/30ms RTT is
 * ~37500 bytes, SRVRUN_CHUNK is 1100 bytes/slice -- ~35 slices) so cwnd can
 * grow to its natural size without outrunning this log. A log that fills
 * mid-transfer does not just refuse new sends: wired_sendsess_sent's caller
 * (srvrun_send_stream_slice) sends the packet over the wire FIRST and only
 * then tries to log it, so a full log means already-sent, already-ACKed-
 * later packets vanish from in-flight accounting entirely. When the log
 * later gains room and starts recording again, those pns are by then far
 * behind largest_acked and trip RFC 9002 6.1.1's packet-threshold loss
 * check the instant they're recorded, stalling cwnd growth. A stream has at
 * most this many packets on the way, over all its paths together, so it bounds
 * the rate at log * packet / RTT; wired_sendsess_widen raises that. */
#ifndef WIRED_SENDSESS_LOG
#define WIRED_SENDSESS_LOG 128
#endif

/** Slices tracked in a borrowed log (wired_sendsess_widen): a whole
 * WIRED_SRVBIGBUF_ROW_CAP row in slices of at least 1280 bytes, and never less
 * than the log it replaces. */
#ifndef WIRED_SENDSESS_WIDE
#if WIRED_SENDSESS_LOG > 512
#define WIRED_SENDSESS_WIDE WIRED_SENDSESS_LOG
#else
#define WIRED_SENDSESS_WIDE 512
#endif
#endif

/** The most slices any session has in its log. */
#define SENDSESS_LOG_MAX                                          \
  (WIRED_SENDSESS_WIDE > WIRED_SENDSESS_LOG ? WIRED_SENDSESS_WIDE \
                                            : WIRED_SENDSESS_LOG)

/** Slices the requeue holds. With several paths, wired_sendsess_forget can
 * leave lost slices in the log beside a full requeue. New data stops at a
 * full log, so at most WIRED_SENDSESS_LOG + 2 slices exist, and each splits
 * at most once (srvrun_impl_srvrun.h asserts it): while one is still whole
 * there are at most 2 * WIRED_SENDSESS_LOG + 3 pieces, one less than log and
 * requeue hold together, so a slice can always be split. */
#define SENDSESS_REQUEUE_CAP \
  (WIRED_PATH_SLOTS > 1 ? WIRED_SENDSESS_LOG + 4 : WIRED_SENDSESS_LOG)

/** One sent slice awaiting acknowledgement. */
typedef struct {
  u64               pn;       /**< key of the packet it went out with */
  wired_sendq_slice sl;       /**< the slice itself */
  int               inflight; /**< 1 until acked (or moved to requeue) */
  u64               sent_ms;  /**< monotonic send time (congestion input) */
} wired_sent_slice;

/** A longer log and its requeue, for a session that has much in flight
 * (wired_sendsess_widen). */
typedef struct {
  wired_sent_slice  log[WIRED_SENDSESS_WIDE];         /**< wired_sendsess.log */
  wired_sendq_slice requeue[WIRED_SENDSESS_WIDE + 4]; /**< its requeue */
  u64               requeue_pn[WIRED_SENDSESS_WIDE + 4]; /**< its requeue_pn */
} wired_sendsess_wide;

/** One in-flight multi-packet response session (see @file above). Not to be
 * copied while active: log and requeue point into it. */
typedef struct {
  wired_sendq q;         /**< unsent tail of the response stream */
  int         active;    /**< 1 while a response is being delivered */
  int         pto_count; /**< probes fired since the last ACK */
  /** Running count of log entries with inflight set, kept in step with
   * every inflight transition so the per-step occupancy queries are O(1)
   * instead of a WIRED_SENDSESS_LOG scan per slot per call. */
  usz inflight_n;
  /** Running sum of sl.len over the in-flight log entries: the sum of
   * inflight_len. Every received ACK reads the counters from inflight_n
   * to requeue_n of every session, so they stand together and before the
   * arrays: a cache line or two per session. */
  usz inflight_sum;
  /** One past the highest log index wired_sendsess_sent filled since the
   * last arm: no entry at or above it is in flight, so log scans stop
   * here (first-free allocation keeps it near the live count). */
  usz log_hi;
  /** Log entries that are lost and wait for a resend where they are, because
   * the requeue was full when their path went away (wired_sendsess_forget):
   * pn is PNKEY_LOST and inflight stays 1, so neither their place in the
   * log nor their bytes are reused. Counted in inflight_n, not in
   * inflight_len. */
  usz                lost_n;
  usz                requeue_n;   /**< entries pending in requeue */
  wired_sent_slice*  log;         /**< sent, not yet acked: log_cap entries */
  usz                log_cap;     /**< entries at log */
  wired_sendq_slice* requeue;     /**< to retransmit: requeue_cap entries */
  usz                requeue_cap; /**< entries at requeue */
  /** RFC 9000 13.3: 1 + the packet key each requeue entry was declared
   * lost (or probed) on, 0 when unknown -- a late ACK of that packet
   * drops the entry instead of resending acknowledged data
   * (wired_sendsess_ack_requeued). */
  u64* requeue_pn;
  u64  taken_pn; /**< requeue_pn of the slice the last take returned */
  /** RFC 9000 19.8: bytes already sent on this QUIC stream before the
   * current arm's round-local offsets. 0 for a single-round response;
   * a streaming response advances this via wired_sendsess_set_base_offset
   * before each re-arm so the STREAM frame's absolute offset keeps
   * counting up instead of restarting at 0 every round. */
  u64 stream_base_offset;
  /** Per path slot, the running sum of sl.len over the log entries in
   * flight on it. */
  usz inflight_len[WIRED_PATH_SLOTS];
  /** What log, requeue and requeue_pn point to from wired_sendsess_arm on,
   * unless wired_sendsess_widen lent a longer one. */
  wired_sent_slice  own_log[WIRED_SENDSESS_LOG];
  wired_sendq_slice own_requeue[SENDSESS_REQUEUE_CAP];    /**< see own_log */
  u64               own_requeue_pn[SENDSESS_REQUEUE_CAP]; /**< see own_log */
} wired_sendsess;

/** Arm the session over a full response byte stream (borrowed; must stay
 * alive until wired_sendsess_done).
 * @param s the session
 * @param stream response bytes (STREAM payload, HEADERS+DATA already framed)
 * @param len byte count at stream
 * @param chunk max stream bytes per packet */
void wired_sendsess_arm(
    wired_sendsess* s, const u8* stream, usz len, usz chunk);

/** Let a session just armed track WIRED_SENDSESS_WIDE slices, in w. Call before
 * the first take.
 * @param s the session
 * @param w its longer log (borrowed; must stay alive as long as the stream) */
void wired_sendsess_widen(wired_sendsess* s, wired_sendsess_wide* w);

/** Grow a session's armed stream by `added` bytes staged directly behind
 * the bytes it was armed over (same buffer -- the caller has already
 * written them at stream + old len). The appended bytes slice out at
 * contiguous offsets; a session whose done already fired re-activates.
 * In-flight and requeued slices are untouched: they keep resolving into
 * the same (unchanged, still-alive) buffer.
 * @param s the session
 * @param added bytes appended behind the armed stream */
void wired_sendsess_extend(wired_sendsess* s, usz added);

/** @return slices currently in flight (sent, unacknowledged). */
usz wired_sendsess_inflight(const wired_sendsess* s);

/** Set the QUIC stream's absolute byte offset that this arm's round-local
 * offset 0 corresponds to (RFC 9000 19.8). Call before arming (or between
 * takes) a streaming response's next round with the total bytes already
 * sent in prior rounds; a single-round response never calls this and stays
 * at the default 0.
 * @param s the session
 * @param base_offset absolute stream bytes sent before this round */
void wired_sendsess_set_base_offset(wired_sendsess* s, u64 base_offset);

/** The absolute QUIC stream offset (RFC 9000 19.8) for slice sl, taken from
 * this session: sl's own (round-local) offset plus stream_base_offset.
 * @param s the session sl came from
 * @param sl a slice from wired_sendsess_take
 * @return the absolute stream byte offset to put on the wire */
u64 wired_sendsess_stream_offset(
    const wired_sendsess* s, const wired_sendq_slice* sl);

/** Take the next slice to transmit: a lost slice still in the log first, since
 * that frees its place, then a requeued one, else the next unsent one.
 * @return 1 with *out filled, 0 if nothing is ready to send. */
int wired_sendsess_take(wired_sendsess* s, wired_sendq_slice* out);

/** The log entry wired_sendsess_take returns next because it is lost and has no
 * place in the requeue (lost_n). One longer than the chunk waits until the
 * requeue has room for its rest.
 * @param s the session
 * @return its index in log, or -1 if there is none. */
int wired_sendsess_lost_next(const wired_sendsess* s);

/** Record that slice sl went out as packet pn (a key) at now_ms (fills a log
 * slot).
 * @return 1, or 0 if the log is full (the caller should stop transmitting
 *   until acknowledgements drain it). */
int wired_sendsess_sent(
    wired_sendsess* s, const wired_sendq_slice* sl, u64 pn, u64 now_ms);

/** Return a just-taken slice whose send failed, so the next take offers it
 * again. A taken slice has already advanced the sendq cursor -- its bytes
 * count as consumed (flow control) but are in no log or requeue, so
 * dropping it on a failed send would leave a permanent hole loss detection
 * can never resend. Call only with the slice the immediately preceding
 * wired_sendsess_take returned.
 * @param s the session sl was taken from
 * @param sl the slice that could not be sent */
void wired_sendsess_untake(wired_sendsess* s, const wired_sendq_slice* sl);

/** @return 1 if log entry e is in flight and inside [lo, hi]. */
int wired_sendsess_covered(const wired_sent_slice* e, u64 lo, u64 hi);

/** Stream bytes currently in flight, on all paths. */
static inline usz wired_sendsess_inflight_bytes(const wired_sendsess* s) {
  return s->inflight_sum;
}

/** Stream bytes currently in flight on one path (its congestion window's
 * occupancy).
 * @param s the session
 * @param slot the path slot
 * @return the bytes */
usz wired_sendsess_inflight_slot(const wired_sendsess* s, int slot);

/** Whether a slice is in flight on one path. A bare FIN is one, too, although
 * it has no bytes.
 * @param s the session
 * @param slot the path slot
 * @return 1 if so, else 0 */
int wired_sendsess_on_slot(const wired_sendsess* s, int slot);

/** Forget the packet numbers of a path whose slot the next path will use, so
 * that no ACK of the new path's numbers can drop the old path's slices. Its
 * slices in flight are queued for a resend; one that does not fit stays in
 * the log as lost (lost_n).
 * @param s the session
 * @param slot the path slot
 * @return entries changed */
usz wired_sendsess_forget(wired_sendsess* s, int slot);

/** Bytes an ACK of [lo, hi] would newly acknowledge, without consuming it.
 * @param s the session
 * @param lo lowest packet number in the range
 * @param hi highest packet number in the range
 * @param newest_sent_ms receives the newest send time among the hits
 *   (untouched when the range hits nothing)
 * @return total stream bytes of the in-flight packets the range covers. */
usz wired_sendsess_peek_ack(
    const wired_sendsess* s, u64 lo, u64 hi, u64* newest_sent_ms);

/** Consume one ACK range [lo, hi]: every logged in-flight packet in the
 * range becomes acknowledged. Unknown packet numbers are ignored. */
void wired_sendsess_ack(wired_sendsess* s, u64 lo, u64 hi);

/** RFC 9000 13.3: drop every requeued slice whose lost packet [lo, hi]
 * now acknowledges -- the data arrived after all (a spurious loss), so it
 * is not retransmitted. In-flight log entries are wired_sendsess_ack's.
 * @param s the session
 * @param lo lowest packet number in the range
 * @param hi highest packet number in the range */
void wired_sendsess_ack_requeued(wired_sendsess* s, u64 lo, u64 hi);

/** One packet declared lost: its packet number plus the slice's own
 * (absolute-offset) identity, everything a stream-frame-grained qlog record
 * needs without the caller re-deriving it from the log entry. */
typedef struct {
  u64 pn;     /**< packet number the slice was declared lost on */
  u64 offset; /**< absolute stream offset (wired_sendsess_stream_offset) */
  u64 length; /**< slice length in bytes */
  u64 fin;    /**< 0 or 1 */
  /** Monotonic send time -- RFC 9002 7.3.1: cwnd is reduced once per
   * recovery period, gated on the lost packet's SEND time, so the caller's
   * cc_on_loss needs this, not the detection time. */
  u64 sent_ms;
} wired_sendsess_lost_slice;

/** Queue every slice in flight on a path for a resend, for a path that stops
 * being used. The keys are kept, so a late ACK still drops the resend. What
 * does not fit the requeue stays in flight: call again. A slice that is queued
 * or in flight elsewhere already, by a probe (wired_sendsess_pto_probe), only
 * leaves the log.
 * @param s the session
 * @param slot the path slot
 * @param moved receives the slices that left the log (0 to skip reporting)
 * @param cap slots at moved
 * @return slices that left the log */
usz wired_sendsess_requeue_slot(
    wired_sendsess* s, int slot, wired_sendsess_lost_slice* moved, usz cap);

/** Declare every in-flight packet lost by RFC 9002 6.1's two independent
 * criteria (packet threshold, 6.1.1, OR time threshold, 6.1.2 -- either one
 * alone is sufficient) and move its slice to the requeue for retransmission
 * (which always uses a fresh packet number via wired_sendsess_sent). Only
 * packets of largest_acked's path are looked at (RFC 10069 1: each path
 * has its own packet numbers).
 * @param s the session
 * @param largest_acked key of the highest packet number the peer has
 *   acknowledged on the path
 * @param now_ms current monotonic time
 * @param loss_delay_us RFC 9002 6.1.2's time threshold, microseconds
 *   (lossdrive_loss_delay; 0 before any RTT sample: the time threshold is
 *   skipped, the packet threshold alone still applies)
 * @param lost receives the lost slices (0 to skip reporting)
 * @param cap slots at lost
 * @return slices newly declared lost. */
usz wired_sendsess_detect_lost(
    wired_sendsess*            s,
    u64                        largest_acked,
    u64                        now_ms,
    u64                        loss_delay_us,
    wired_sendsess_lost_slice* lost,
    usz                        cap);

/** RFC 9002 6.2 / 6.2.4: queue copies of a path's two oldest in-flight slices
 * for a probe retransmit (up to two probe datagrams). The originals stay in
 * flight -- a PTO is not a loss -- until acknowledged or declared lost.
 * A no-op while a resend is already queued.
 * @param s the session
 * @param slot the path slot whose probe timer fired
 * @return 1 if a copy was queued, 0 otherwise. */
int wired_sendsess_pto_probe(wired_sendsess* s, int slot);

/** Fire one probe timeout (RFC 9002 6.2): wired_sendsess_pto_probe, and
 * count the probe once. Any ACK resets the count (wired_sendsess_ack).
 * @param s the session
 * @param slot the path slot
 * @param max probes allowed since the last ACK
 * @return 1 (probed, or nothing was in flight), 0 once the budget is spent —
 *   the caller should tear the connection down. */
int wired_sendsess_pto_fire(wired_sendsess* s, int slot, int max);

/** The send time of a path's oldest in-flight slice — what a PTO deadline
 * (RFC 9002 6.2) counts forward from. The caller compares this against its
 * own now/RTT-derived PTO duration before calling wired_sendsess_pto_fire,
 * so a session with nothing in flight yet, or whose oldest slice is still
 * well within its PTO window, is never probed too early.
 * @param s the session
 * @param slot the path slot
 * @param out receives the oldest in-flight entry's sent_ms (untouched if
 *   nothing is in flight)
 * @return 1 with *out filled, 0 if nothing is currently in flight. */
int wired_sendsess_oldest_sent_ms(const wired_sendsess* s, int slot, u64* out);

/** The lowest round-local offset an unacknowledged slice (in flight or
 * requeued) still needs to retransmit from, or q.cur when none is pending:
 * every byte below this is acknowledged (or never taken) and its ring
 * storage may be reclaimed for new bytes.
 * @param s the session
 * @return the lowest still-live round-local offset */
usz wired_sendsess_reclaim_base(const wired_sendsess* s);

/** Free bytes of a cap-byte ring behind s's queue: capacity minus the live
 * span (queued end minus wired_sendsess_reclaim_base). The caller may write
 * this many new bytes into the ring (from position q.len % cap, not
 * crossing the wrap in one write) and wired_sendsess_extend over them.
 * @param s the session (its queue armed over the cap-byte ring)
 * @param cap the ring's capacity in bytes
 * @return bytes reclaimable for appended stream data */
usz wired_sendsess_ring_room(const wired_sendsess* s, usz cap);

/** @return 1 once everything was sent and acknowledged (session finished);
 *   also clears active. Inactive sessions report 0. */
int wired_sendsess_done(wired_sendsess* s);

#endif
