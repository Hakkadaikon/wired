#include "app/webrtc/peer/rtcpeer_impl.h"
#include "crypto/symmetric/hash/hash/sha256.h"

/* Another offer of a peer that exists. */

/* RFC 8842 5.4: another certificate or tls-id asks for a new DTLS
 * association, which is a new peer here. */
static int rtcpeer_same_tls(const rtcpeer* p, const rtcsdp_offer* o) {
  u8 id[32];
  wired_sha256(o->tls_id.p, o->tls_id.n, id);
  return bytes_span_eq(
             wired_span_of(o->fp, 32), wired_span_of(p->g.peer_fp, 32)) &&
         bytes_span_eq(wired_span_of(id, 32), wired_span_of(p->g.tls_id, 32));
}

static int rtcpeer_same_data(const rtcpeer* p, const rtcsdp_offer* o) {
  return o->n == p->g.line_n && o->sctp_port == p->g.sctp_port &&
         o->max_msg == p->g.max_msg;
}

/* All of it was set over zeros, so the octets compare. */
static int rtcpeer_same_lines(const rtcpeer* p, const rtcsdp_offer* o) {
  rtcpeer_line line[RTCSDP_MEDIA_MAX];
  rtcpeer_lines(o, line);
  return bytes_span_eq(
      wired_span_of((const u8*)line, sizeof line),
      wired_span_of((const u8*)p->g.line, sizeof line));
}

static int rtcpeer_same(const rtcpeer* p, const rtcsdp_offer* o) {
  return rtcpeer_same_tls(p, o) && rtcpeer_same_data(p, o) &&
         rtcpeer_same_lines(p, o);
}

/* A restart that cannot be answered did not happen. */
static int rtcpeer_restart(rtcpeer* p, const rtcsdp_offer* o, wired_obuf* out) {
  icelite was = p->g.ice;
  int     ok;
  p->g.sess_ver++;
  ok = icelite_set_remote(&p->g.ice, o->ufrag, o->pwd) &&
       rtcpeer_answer(p, o, out);
  if (!ok) {
    p->g.ice = was;
    p->g.sess_ver--;
  }
  bytes_wipe(&was, sizeof was);
  return ok;
}

static int rtcpeer_renew(rtcpeer* p, wired_span offer, wired_obuf* answer) {
  rtcsdp_offer o;
  return rtcsdp_parse_offer(offer, &o) && rtcpeer_same(p, &o) &&
         rtcpeer_restart(p, &o, answer);
}

int wired_rtc_reoffer(
    wired_rtc* r, u64 now_ms, usz peer, wired_span offer, wired_obuf* answer) {
  rtcpeer* p;
  int      ok;
  rtcpeer_sweep(r, now_ms);
  p = rtcpeer_of(r, peer);
  if (!p) {
    return 0;
  }
  ok = rtcpeer_begin(p) && rtcpeer_renew(p, offer, answer);
  rtcpeer_end(p);
  return ok;
}
