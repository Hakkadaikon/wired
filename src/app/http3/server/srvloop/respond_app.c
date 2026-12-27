#include "app/http3/server/srvloop/respond_impl.h"
#include "common/bytes/util/num.h"
#include "transport/packet/frame/frame/mpfr.h"

static int  app_ack_ecn_any_seen(const srvloop_path* p);
static void app_ack_set_ecn(const srvloop_path* p, ack_frame* f);
static usz  app_ack_encode_ranges(
    const wired_srvloop* l, int slot, u8* buf, usz cap);
static usz  app_ack_kept(const ack_frame* f, u64 floor1);
static void app_ack_prune(ack_frame* f, u64 floor1);

/* RFC 9000 13.2.1/13.2.2/19.3: whether an ACK is owed on the App pn space
 * right now (ackpolicy, already latched by srvloop.c's receive path). */
int wired_srvloop_ack_due(const wired_srvloop* l) {
  int due = 0;
  for (int i = 0; i < srvloop_path_n(l); i++) {
    due |= ackpolicy_should_ack(
        &l->path[i].app_ack_policy, l->now_ms, WIRED_SRVLOOP_MAX_ACK_DELAY_MS);
  }
  return due;
}

/* 1 if p has ever counted an ECT(0)/ECT(1)/CE datagram. Split out of
 * app_ack_set_ecn so its && chain doesn't push that function's CCN past the
 * gate (ccn-and-complexity.md: each && is its own branch). */
static int app_ack_ecn_any_seen(const srvloop_path* p) {
  return p->ecn_ect0 != 0 || p->ecn_ect1 != 0 || p->ecn_ce != 0;
}

/* RFC 9000 19.3.2: attach p's cumulative ECN counts to f (type 0x03) when at
 * least one of ECT(0)/ECT(1)/CE has ever been seen on this path; leaves
 * f as a plain type-0x02 ACK (has_ecn stays 0) when all three are still zero
 * -- the pre-existing non-ECN wire format for a connection/path that never
 * reported an ECN-marked datagram. */
static void app_ack_set_ecn(const srvloop_path* p, ack_frame* f) {
  if (!app_ack_ecn_any_seen(p)) {
    return;
  }
  f->has_ecn = 1;
  f->ect0    = p->ecn_ect0;
  f->ect1    = p->ecn_ect1;
  f->ce      = p->ecn_ce;
}

/* Ranges descend, so the ones still worth reporting -- any part at or
 * above floor1 -- are a prefix; range 0 (the largest) always stays. */
static usz app_ack_kept(const ack_frame* f, u64 floor1) {
  usz n = 1;
  while (n < f->n_ranges && f->ranges[n].hi >= floor1) {
    n++;
  }
  return n;
}

/* RFC 9000 13.2.3: drop what the peer already knows we received -- packets
 * below floor1 (1 + the Largest Acknowledged of our acknowledged ACKs). */
static void app_ack_prune(ack_frame* f, u64 floor1) {
  ack_range* last;
  f->n_ranges = app_ack_kept(f, floor1);
  last        = &f->ranges[f->n_ranges - 1];
  if (last->lo < floor1 && last->hi >= floor1) {
    last->lo = floor1;
  }
}

/* RFC 10069 2.3: with multipath a PATH_ACK naming p instead of an ACK. */
static usz app_ack_encode(
    const wired_srvloop* l,
    const srvloop_path*  p,
    wired_mspan          out,
    const ack_frame*     f) {
  return l->mp_on ? mpfr_ack_encode(out.p, out.n, p->path_id, f)
                  : ack_encode(out.p, out.n, f);
}

/* RFC 9000 19.3: encode a full multi-range ACK frame from slot's App pn
 * space's received-pn window (pnspaces_recv, RFC 9000 12.3/13.2.1),
 * with an ack_delay reflecting how long the oldest unacked eliciting packet
 * has waited (ack_delay_encode, RFC 9000 19.3/13.2.5), and this
 * path's cumulative ECN counts (RFC 9000 19.3.2, app_ack_set_ecn).
 * Returns the encoded length, 0 if the window is empty or encoding fails
 * (e.g. the range count would overflow ACK_MAX_RANGES -- caller then
 * sends no ACK this round rather than a corrupt one). */
static usz app_ack_encode_ranges(
    const wired_srvloop* l, int slot, u8* buf, usz cap) {
  const srvloop_path* p = &l->path[slot];
  u64                 raw[2 * ACK_MAX_RANGES + 1];
  u64                 largest;
  u64obuf             ranges = {raw, sizeof raw / sizeof raw[0], 0};
  ack_frame           f      = {0};
  if (!pnspaces_ack_ranges(
          &p->ack_recv, PNS_APP, &(pnspaces_ack_out){&largest, &ranges})) {
    return 0;
  }
  /* RFC 9000 13.2.4: past ACK_MAX_RANGES ranges, send the newest ones
   * rather than no ACK at all (2k-1 raw entries = k ranges) */
  if (!ackrangeconv_to_frame(
          largest, raw, u64_min(ranges.len, 2 * ACK_MAX_RANGES - 1), &f)) {
    return 0;
  }
  app_ack_prune(&f, p->floor1);
  f.ack_delay = ack_delay_encode(
      (l->now_ms - p->app_ack_policy.since_tick) * 1000,
      ACK_DELAY_EXPONENT_DEFAULT);
  app_ack_set_ecn(p, &f);
  return app_ack_encode(l, p, wired_mspan_of(buf, cap), &f);
}

/* One bit per slot that owes an ACK. */
static u32 app_ack_owing(const wired_srvloop* l) {
  u32 slots = 0;
  for (int i = 0; i < srvloop_path_n(l); i++) {
    slots |= (u32)(l->path[i].app_ack_policy.pending != 0) << i;
  }
  return slots;
}

/* Append slot's ACK to out and note it in ack_slots, unless it does not fit. */
static void app_ack_put(wired_srvloop* l, int slot, wired_obuf* out) {
  usz n =
      app_ack_encode_ranges(l, slot, out->p + out->len, out->cap - out->len);
  out->len += n;
  l->ackst.ack_slots |= (u8)((n != 0) << slot);
}

/* The ACKs of slots, as many as fit; returns their length. */
static usz app_ack_put_all(wired_srvloop* l, u32 slots, u8* buf, usz cap) {
  wired_obuf out     = obuf_of(buf, cap);
  l->ackst.ack_slots = 0;
  for (int i = 0; i < srvloop_path_n(l); i++) {
    if (slots >> i & 1) {
      app_ack_put(l, i, &out);
    }
  }
  return out.len;
}

/* RFC 9000 13.2.1: append a multi-range ACK of the App pn space's received
 * packets to a 1-RTT payload that already carries other data (confirmation
 * or a 200 response) -- piggybacking costs nothing extra on the wire, so
 * these paths always attach a pending ACK rather than waiting out the delay
 * window on a packet that's going out anyway. Nothing to append (the App
 * space's window is empty) is the only reason this returns 0. Clears the
 * pending state once encoded (ackpolicy_on_ack_sent) so the next
 * step's due-check starts fresh. */
usz srvloop_app_ack_append(wired_srvloop* l, u8* buf, usz cap) {
  usz n = app_ack_put_all(l, app_ack_owing(l) | 1u << l->rxp, buf, cap);
  wired_srvloop_ack_mark_sent(l);
  return n;
}

/* RFC 9000 13.2.1/13.2.2: append an ACK ONLY when one is actually due
 * (ackpolicy_should_ack) -- for srvloop_emit_ack_only's bare-ACK packet, where
 * sending one costs a whole extra packet on the wire, so the delay window
 * genuinely matters (unlike srvloop_app_ack_append's piggyback callers above).
 * Suppressed while ack_defer is set: the driving loop (srvrun.c) piggybacks
 * or flushes the pending ACK itself this step. */
usz srvloop_app_ack_append_if_due(wired_srvloop* l, u8* buf, usz cap) {
  if (l->ackst.ack_defer) {
    return 0;
  }
  if (!wired_srvloop_ack_due(l)) {
    return 0;
  }
  return srvloop_app_ack_append(l, buf, cap);
}

usz wired_srvloop_ack_peek(wired_srvloop* l, u8* buf, usz cap) {
  return app_ack_put_all(l, app_ack_owing(l), buf, cap);
}

void wired_srvloop_ack_mark_sent(wired_srvloop* l) {
  for (int i = 0; i < srvloop_path_n(l); i++) {
    if (l->ackst.ack_slots >> i & 1) {
      ackpolicy_on_ack_sent(&l->path[i].app_ack_policy);
    }
  }
}

usz srvloop_ack_ping(const wired_srvloop* l, u8* buf) {
  buf[0] = 0x01; /* PING (RFC 9000 19.2); unused when 0 is returned */
  return l->path[l->txp].nonelicit_n >= WIRED_SRVLOOP_ELICIT_EVERY;
}
