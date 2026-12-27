#include "app/http3/server/srvloop/srvloop_impl.h"

static int  srvloop_close_type(u64 type);
static u64  srvloop_close_alert_code(const conn_close_frame* cc);
static void srvloop_push_ack(srvloop_path* p, u64 lo, u64 hi);
static int  srvloop_ecn_newer(const srvloop_path* p, const ack_frame* f);
static void srvloop_note_ecn(srvloop_path* p, const ack_frame* f);
static void srvloop_take_ack(wired_srvloop* l, const framewalk_item* fr);
static void srvloop_note_largest(srvloop_path* p, const ack_frame* f);

/* RFC 9000 19.19: 1 if type is either CONNECTION_CLOSE variant. */
static int srvloop_close_type(u64 type) {
  return type == FRAME_CONN_CLOSE_TPT || type == FRAME_CONN_CLOSE_APP;
}

/* RFC 9000 19.19: only the transport variant carries a CRYPTO_ERROR; a
 * 0x1d code belongs to the application (e.g. H3_NO_ERROR 0x100), so it is
 * not reported as a TLS alert. */
static u64 srvloop_close_alert_code(const conn_close_frame* cc) {
  return cc->is_app ? 0 : cc->error_code;
}

/* RFC 9000 10.2.2: 1 if the opened payload carries a CONNECTION_CLOSE frame
 * (either variant, any encryption level — the peer is closing or draining),
 * with its error code in *code (0 if the frame does not decode) for the
 * close log (RFC 9846 6.2: a CRYPTO_ERROR carries the peer's TLS alert). */
int srvloop_has_close(wired_span pl, u64* code) {
  framewalk        it;
  framewalk_item   fr;
  conn_close_frame cc = {0, 0, 0, 0, 0};
  framewalk_init(&it, pl.p, pl.n);
  while (framewalk_next(&it, &fr)) {
    if (srvloop_close_type(fr.type)) {
      frame_get_conn_close(fr.start, fr.remaining, &cc);
      *code = srvloop_close_alert_code(&cc);
      return 1;
    }
  }
  return 0;
}

/* Record one ACK range on p's per-step list; overflow is dropped. */
static void srvloop_push_ack(srvloop_path* p, u64 lo, u64 hi) {
  if (p->ack_n >= sizeof p->ack_lo / sizeof p->ack_lo[0]) {
    return;
  }
  p->ack_lo[p->ack_n] = lo;
  p->ack_hi[p->ack_n] = hi;
  p->ack_n++;
}

/* 1 if f's ECN counts should replace the step's latched ones: a type-0x03
 * ACK, and none latched yet or f acknowledges at least as large a packet
 * number (RFC 9000 13.4.2.1 -- a reordered older ACK carries smaller
 * cumulative counts and must not be mistaken for a regression). */
static int srvloop_ecn_newer(const srvloop_path* p, const ack_frame* f) {
  return f->has_ecn &&
         (!p->ecn_ack_seen || f->ranges[0].hi >= p->ecn_ack_largest);
}

/* Latch a type-0x03 ACK's ECN counts for the caller's per-step ECN
 * validation (RFC 9000 13.4.2) -- counts are cumulative, largest wins. */
static void srvloop_note_ecn(srvloop_path* p, const ack_frame* f) {
  if (!srvloop_ecn_newer(p, f)) {
    return;
  }
  p->ecn_ack_seen    = 1;
  p->ecn_ack_largest = f->ranges[0].hi;
  p->ecn_ack_ect0    = f->ect0;
  p->ecn_ack_ect1    = f->ect1;
  p->ecn_ack_ce      = f->ce;
}

/* RFC 9002 5.1: latch f as the step's RTT-sample frame when it is the
 * first ACK this step or acknowledges a larger packet than the latched. */
static void srvloop_note_largest(srvloop_path* p, const ack_frame* f) {
  if (p->ack_n != 0 && f->ranges[0].hi <= p->largest) {
    return;
  }
  p->largest   = f->ranges[0].hi;
  p->delay_raw = f->ack_delay;
}

/* Decode one ACK or PATH_ACK frame and record its ranges (RFC 9000 19.3) for
 * the path it is for, whichever path it came on (RFC 10069 3.1). */
static void srvloop_take_ack(wired_srvloop* l, const framewalk_item* fr) {
  ack_frame     f;
  int           slot = srvloop_mp_ack_read(l, fr, &f);
  srvloop_path* p;
  if (slot < 0) {
    return;
  }
  p = &l->path[slot];
  srvloop_note_largest(p, &f);
  for (usz i = 0; i < f.n_ranges; i++) {
    u64 lo = pnkey_of(slot, f.ranges[i].lo);
    u64 hi = pnkey_of(slot, f.ranges[i].hi);
    srvloop_ackd_on_acked(l, lo, hi); /* RFC 9000 13.2.3 */
    srvloop_push_ack(p, lo, hi);
  }
  srvloop_note_ecn(p, &f);
}

/* Surface every ACK frame in the opened payload to the caller's per-step
 * list (RFC 9000 19.3) — the caller consumes them to advance its own sent
 * bookkeeping (e.g. a multi-packet response in flight). */
void srvloop_collect_acks(wired_srvloop* l, wired_span pl) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, pl.p, pl.n);
  while (framewalk_next(&it, &fr)) {
    if (srvloop_ack_kind(frame_classify(fr.type))) {
      srvloop_take_ack(l, &fr);
    }
  }
}

/* RFC 9000 13.2.1/13.2.2: an ack-eliciting packet in this pn space records
 * pn into its receive window (dedup + reordering-tolerant) and raises the
 * pending count that decides whether/when an ACK is owed. A non-eliciting
 * packet (e.g. ACK-only) touches neither -- receiving only ACKs is never
 * itself a reason to ACK. */
void srvloop_note_ack_owed(
    pnspaces_recv* recv,
    int            space,
    ackpolicy*     policy,
    int            eliciting,
    u64            pn,
    u64            now_ms,
    int            urgent) {
  if (!eliciting) {
    return;
  }
  pnspaces_on_recv(recv, space, pn);
  ackpolicy_on_eliciting(policy, now_ms);
  if (urgent) {
    ackpolicy_on_urgent(policy);
  }
}
