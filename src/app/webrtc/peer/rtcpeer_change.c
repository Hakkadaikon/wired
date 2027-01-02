#include "app/webrtc/peer/rtcpeer_impl.h"
#include "crypto/symmetric/hash/hash/sha256.h"

/* What another offer may not change (RFC 3264 8, RFC 9429 5.8.3). */

static int rtcpeer_digest_is(wired_span s, const u8* was) {
  u8 now[32];
  wired_sha256(s.p, s.n, now);
  return bytes_span_eq(wired_span_of(now, 32), wired_span_of(was, 32));
}

/* RFC 8842 5.4: another certificate or tls-id asks for a new DTLS
 * association, which is a new peer here. */
static int rtcpeer_same_tls(const rtcpeer* p, const rtcsdp_offer* o) {
  return bytes_span_eq(
             wired_span_of(o->fp, 32), wired_span_of(p->g.peer_fp, 32)) &&
         rtcpeer_digest_is(o->tls_id, p->g.tls_id);
}

/* ---- o= ---- */

/* All of it was set over zeros, so the octets compare. */
static int rtcpeer_same_lines(const rtcpeer* p, const rtcpeer_line* line) {
  return bytes_span_eq(
      wired_span_of((const u8*)line, sizeof p->g.line),
      wired_span_of((const u8*)p->g.line, sizeof p->g.line));
}

static int rtcpeer_same_ufrag(const rtcpeer* p, const rtcsdp_offer* o) {
  const icelite_remote* r = &p->g.ice.remote;
  return bytes_span_eq(o->ufrag, wired_span_of(r->ufrag, r->ufrag_n)) &&
         bytes_span_eq(o->pwd, wired_span_of(r->pwd, r->pwd_n));
}

static int rtcpeer_same_data(const rtcpeer* p, const rtcsdp_offer* o) {
  return (o->n == p->g.line_n) & (o->sctp_port == p->g.want_port) &
         (o->max_msg == p->g.max_msg) & (o->ct_bps == p->g.ct_bps);
}

static int rtcpeer_repeats(
    const rtcpeer* p, const rtcsdp_offer* o, const rtcpeer_line* line) {
  return rtcpeer_same_data(p, o) && rtcpeer_same_ufrag(p, o) &&
         rtcpeer_same_lines(p, line);
}

/* RFC 3264 8: "If the version in the origin line does not increment, the SDP
 * MUST be identical", and an offer older than the last is one that was late
 * or was copied (11). */
static int rtcpeer_in_order(
    const rtcpeer* p, const rtcsdp_offer* o, const rtcpeer_line* line) {
  if (o->sess_ver == p->g.offer_ver) {
    return o->sess_id == p->g.offer_id && rtcpeer_repeats(p, o, line);
  }
  return (o->sess_id == p->g.offer_id) & (o->sess_ver > p->g.offer_ver);
}

/* ---- ICE ---- */

/* RFC 8839 4.4.2.1: without a restart these MUST be the same. */
static int rtcpeer_ice_ok(const rtcpeer* p, const rtcsdp_offer* o) {
  return !rtcpeer_same_ufrag(p, o) ||
         (o->ice_pacing == p->g.ice_pacing &&
          rtcpeer_digest_is(o->ice_options, p->g.ice_opt));
}

/* ---- sections ---- */

static int rtcpeer_same_mid(const rtcpeer_line* a, const rtcpeer_line* b) {
  return bytes_span_eq(
      wired_span_of(a->mid, a->mid_n), wired_span_of(b->mid, b->mid_n));
}

/* RFC 8285 7: "MUST NOT be altered (remapped)" */
static int rtcpeer_same_id(u8 a, u8 b) { return !a | !b | (a == b); }

static int rtcpeer_same_ext(const rtcpeer_line* a, const rtcpeer_line* b) {
  return rtcpeer_same_id(a->mid_ext, b->mid_ext) &
         rtcpeer_same_id(a->tcc_ext, b->tcc_ext);
}

static int rtcpeer_same_line(const rtcpeer_line* a, const rtcpeer_line* b) {
  return a->kind == b->kind && rtcpeer_same_mid(a, b) && rtcpeer_same_ext(a, b);
}

/* A section that was or is rejected may become anything: its place in the
 * list is free (RFC 3264 8.1, 8.2, RFC 9429 5.2.2). */
static int rtcpeer_line_follows(
    const rtcpeer_line* was, const rtcpeer_line* l) {
  return (!was->kind | !l->kind) || rtcpeer_same_line(was, l);
}

/* RFC 3264 8.3.2: a payload type keeps its codec for the whole session. */
static int rtcpeer_pt_ok(const rtcpeer* p, const rtcpeer_line* l) {
  u8 was = p->g.pt_kind[l->pt & 127];
  return !rtcpeer_is_media(l) || !was || was == l->kind;
}

/* Media that comes later needs the SRTP keys DTLS agreed on at the start
 * (RFC 5764 4.2). */
static int rtcpeer_line_keyed(const rtcpeer* p, const rtcpeer_line* l) {
  return !p->g.up || p->g.out.profile || !rtcpeer_is_media(l);
}

static int rtcpeer_line_ok(const rtcpeer* p, const rtcpeer_line* line, usz i) {
  return rtcpeer_line_follows(&p->g.line[i], &line[i]) &&
         rtcpeer_pt_ok(p, &line[i]) && rtcpeer_line_keyed(p, &line[i]);
}

/* The i-th section is the i-th one of the last offer, and there are never
 * fewer (RFC 3264 8). The tagged one is not rejected alone (RFC 9143
 * 7.3.3). */
static int rtcpeer_sections_ok(
    const rtcpeer* p, const rtcsdp_offer* o, const rtcpeer_line* line) {
  int ok = o->n >= p->g.line_n && !o->tag_moved;
  for (usz i = 0; i < o->n; i++) {
    ok &= rtcpeer_line_ok(p, line, i);
  }
  return ok;
}

/* One that came from a callback waits for its end: see rtcpeer_settle. */
static int rtcpeer_timely(
    const rtcpeer* p, const rtcsdp_offer* o, const rtcpeer_line* line) {
  return !p->g.due && rtcpeer_in_order(p, o, line);
}

static int rtcpeer_transport_ok(const rtcpeer* p, const rtcsdp_offer* o) {
  return rtcpeer_same_tls(p, o) && rtcpeer_ice_ok(p, o);
}

int rtcpeer_follows(
    const rtcpeer* p, const rtcsdp_offer* o, const rtcpeer_line* line) {
  return rtcpeer_transport_ok(p, o) && rtcpeer_timely(p, o, line) &&
         rtcpeer_sections_ok(p, o, line);
}
