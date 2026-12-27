#include "app/http3/server/srvloop/respond_impl.h"
#include "common/bytes/util/num.h"
#include "transport/packet/frame/frame/mpfr.h"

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
usz srvloop_ack_encode_ranges(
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
