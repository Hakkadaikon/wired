#include "app/http3/server/srvloop/srvloop_impl.h"

static int opened_is_short(const srvloop_opened* o);
static u64 short_pn(
    const wired_srvloop* l, const wired_server* s, wired_mspan p);
static int step_newer_dropped(
    const wired_srvloop* l, const wired_server* s, const srvloop_opened* o);
static int step_admit(
    wired_srvloop* l, wired_server* s, const srvloop_opened* o, wired_span pl);
static int step_mp(
    const wired_srvloop* l, const wired_server* s, const srvloop_opened* o);
static u64 step_error(
    wired_srvloop*        l,
    const wired_server*   s,
    const srvloop_opened* o,
    wired_span            pl);
static int step_crypto_free(const srvloop_opened* o);
static int step_crypto_ok(
    const wired_srvloop_conn* conn, const srvloop_opened* o, wired_span pl);
static void step_note_close(
    wired_srvloop* l, const srvloop_opened* o, wired_span pl);
static int step_refused(
    wired_srvloop*        l,
    const wired_server*   s,
    const srvloop_opened* o,
    wired_span            pl);
static int np_above(const wired_srvloop* l);
static int step_np_raises(
    const wired_srvloop* l, const srvloop_opened* o, wired_span pl);
static void step_note_np(
    wired_srvloop* l, const srvloop_opened* o, wired_span pl);
static void step_note_ack(
    wired_srvloop* l, const wired_srvloop_recv_out* ro, u32 kinds);
static void step_frames(
    const wired_srvloop_conn*     conn,
    const wired_srvloop_recv_out* ro,
    const srvloop_opened*         o);

/* A short-header 1-RTT packet (not a long-header 0-RTT one). */
static int opened_is_short(const srvloop_opened* o) {
  return o->level == LEVEL_ONERTT && !srvloop_app_pkt_is_long(o->pkt.p[0]);
}

/* RFC 9000 A.3: a short-header packet's full pn, decoded against the
 * largest received so far without recording it. */
static u64 short_pn(
    const wired_srvloop* l, const wired_server* s, wired_mspan p) {
  return pnum_decode(
      p.p + 1u + s->sdrv.iscid_len, (p.p[0] & 0x03u) + 1u,
      srvloop_app_largest_pn(l));
}

/* RFC 9000 9.6.2: drop_newer is set and o is numbered above everything
 * received so far. */
static int step_newer_dropped(
    const wired_srvloop* l, const wired_server* s, const srvloop_opened* o) {
  return l->drop_newer && opened_is_short(o) &&
         short_pn(l, s, o->pkt) > srvloop_app_largest_pn(l);
}

/* RFC 10069 2 / 4: multipath is on for a 1-RTT packet once the handshake is
 * complete; its frames are known, and refused, in the packets before that as
 * soon as both sides offered it. */
static int step_mp(
    const wired_srvloop* l, const wired_server* s, const srvloop_opened* o) {
  return opened_is_short(o) ? l->mp_on : s->sdrv.mp_on;
}

/* RFC 9000 12.4: an opened packet whose header bits or frames are a
 * connection error latches the code (the first one this step keeps it) and
 * is not processed further. */
static u64 step_error(
    wired_srvloop*        l,
    const wired_server*   s,
    const srvloop_opened* o,
    wired_span            pl) {
  u64 e = srvloop_payload_error(l, o->level, o->pkt.p[0], pl, step_mp(l, s, o));
  return e ? e : srvloop_rxacct_kinds(l, pl, o->kinds);
}

static int step_refused(
    wired_srvloop*        l,
    const wired_server*   s,
    const srvloop_opened* o,
    wired_span            pl) {
  u64 e = step_error(l, s, o, pl);
  if (!l->transport_error) {
    l->transport_error = e;
  }
  return e != 0;
}

/* 1 iff the opened packet is to be processed: its pn recorded unless it is
 * a discarded newer one, then rejected if a duplicate, which RFC 9000 12.3
 * says to discard after removing protection, or if it is malformed
 * (step_refused). */
static int step_admit(
    wired_srvloop* l, wired_server* s, const srvloop_opened* o, wired_span pl) {
  if (step_newer_dropped(l, s, o)) {
    return 0;
  }
  srvloop_note_app_rx(l, s, o);
  srvloop_note_hs_rx(l, o);
  return !srvloop_step_dup(l, o->level) && !step_refused(l, s, o, pl);
}

/* The just-recorded application pn is above every earlier non-probing one
 * (compared before np_hi is updated). */
static int np_above(const wired_srvloop* l) {
  return !l->np_seen || l->app_rx_pn > l->np_hi;
}

static int step_np_raises(
    const wired_srvloop* l, const srvloop_opened* o, wired_span pl) {
  (void)pl;
  return o->level == LEVEL_ONERTT && framewalk_kinds_non_probing(o->kinds) &&
         np_above(l);
}

/* RFC 9000 9.3: compare against the largest non-probing pn, then raise it.
 * Only a short-header packet sets step_np_new; a 0-RTT one only raises. */
static void step_note_np(
    wired_srvloop* l, const srvloop_opened* o, wired_span pl) {
  int raised = step_np_raises(l, o, pl);
  if (opened_is_short(o)) {
    l->step_np_new = raised;
  }
  if (!raised) {
    return;
  }
  l->np_hi   = l->app_rx_pn;
  l->np_seen = 1;
}

/* A 1-RTT packet without CRYPTO: wired_server_crypto_level_ok's walk would
 * find none and pass it. */
static int step_crypto_free(const srvloop_opened* o) {
  return o->level == LEVEL_ONERTT && !(o->kinds & 1u << FK_CRYPTO);
}

static int step_crypto_ok(
    const wired_srvloop_conn* conn, const srvloop_opened* o, wired_span pl) {
  return step_crypto_free(o) ||
         wired_server_crypto_level_ok(conn->s, o->level, pl);
}

/* Record the packet just dispatched for acknowledgement -- unless one of
 * its stray STREAM frames found no room (dispatch_stray.c): that packet is
 * left unacknowledged, so the peer sends it again. */
static void step_note_ack(
    wired_srvloop* l, const wired_srvloop_recv_out* ro, u32 kinds) {
  if (srvloop_stray_ackable(l)) {
    srvloop_step_note_ack_owed(
        l, framewalk_kinds_ack_eliciting(kinds), ro->level);
  }
}

/* The admitted packet's frames: ACKs, ack-owed bookkeeping, then dispatch
 * -- unless its encryption level may not carry the CRYPTO it holds
 * (wired_server_crypto_level_ok; Initial is never dispatched after boot). */
static void step_frames(
    const wired_srvloop_conn*     conn,
    const wired_srvloop_recv_out* ro,
    const srvloop_opened*         o) {
  srvloop_step_acks(conn->l, o, ro->payload);
  if (step_crypto_ok(conn, o, ro->payload)) {
    srvloop_step_dispatch(conn, ro->payload, o->kinds);
  }
  srvloop_step_note_mp(conn, o->level);
  step_note_ack(conn->l, ro, o->kinds);
}

/* RFC 9000 10.2.2: latch the peer's CONNECTION_CLOSE, when pl has one. */
static void step_note_close(
    wired_srvloop* l, const srvloop_opened* o, wired_span pl) {
  if (o->kinds & 1u << FK_CONNECTION_CLOSE) {
    l->peer_closed |= srvloop_has_close(pl, &l->peer_close_code);
  }
}

/* RFC 9000 13.4.1: an admitted (opened, non-duplicate) application-space
 * packet's ECN codepoint counts toward the cumulative ACK_ECN totals. */
static void step_note_ecn(wired_srvloop* l, int level) {
  if (level == LEVEL_ONERTT) {
    wired_srvloop_ecn_note(l, l->rx_ecn);
  }
}

/* An opened packet: admitted (step_admit), then its frames processed. */
void srvloop_step_opened(
    const wired_srvloop_conn*     conn,
    const wired_srvloop_recv_out* ro,
    wired_mspan                   pkt) {
  wired_srvloop* l = conn->l;
  srvloop_opened o = {ro->level, pkt, framewalk_kinds(ro->payload)};
  if (!step_admit(l, conn->s, &o, ro->payload)) {
    return;
  }
  l->rx_admitted[o.level]++;
  step_note_ecn(l, o.level);
  step_note_np(l, &o, ro->payload);
  step_note_close(l, &o, ro->payload);
  step_frames(conn, ro, &o);
}
