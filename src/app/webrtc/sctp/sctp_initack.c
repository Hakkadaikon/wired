#include "app/webrtc/sctp/sctp_impl.h"

/* INIT ACK in: RFC 9260 5.1 C, 3.3.3. */

static void sctp_report_params(sctp_call* c, const sctp_peerinit* p) {
  if (p->nunk) {
    sctp_add_error(c, SCTP_E_PARAMS, wired_span_of(p->unk, p->nunk));
  }
}

static void sctp_echo(sctp_call* c, const sctp_peerinit* p) {
  sctp*           s    = c->s;
  const sctp_peer peer = {
      .tag  = p->tag,
      .tsn  = p->tsn,
      .rwnd = p->rwnd,
      .out  = p->mis,
      .in   = p->os,
      .ext  = sctp_ext_bits(s, p),
  };
  sctp_tcb_peer(s, &peer);
  bytes_memcpy(s->cookie, p->cookie.p, p->cookie.n);
  s->cookie_len = (u16)p->cookie.n;
  s->state      = SCTP_COOKIE_ECHOED;
  sctp_send_cookie(c);
  sctp_report_params(c, p);
}

/* 5.1: no usable cookie. */
static void sctp_no_cookie(sctp_call* c, const sctp_peerinit* p) {
  static const u8 missing[6] = {0, 0, 0, 1, 0, 7};
  c->s->peer_tag             = p->tag;
  if (p->cookie.n) {
    sctp_fail(c, SCTP_E_RESOURCE, wired_span_of(0, 0), SCTP_DOWN_ERROR);
  } else {
    sctp_fail(
        c, SCTP_E_MISSING, wired_span_of(missing, sizeof missing),
        SCTP_DOWN_ERROR);
  }
}

static int sctp_cookie_fits(wired_span ck) {
  return ck.n > 0 && ck.n <= sizeof((sctp*)0)->cookie;
}

static void sctp_take_init_ack(sctp_call* c, const sctp_peerinit* p) {
  if (sctp_cookie_fits(p->cookie)) {
    sctp_echo(c, p);
  } else {
    sctp_no_cookie(c, p);
  }
}

/* 3.3.3: a tag, OS or MIS of 0 (or a host name) ends the attempt, a small
 * window only drops the packet. Tag 0 is answered with our own and T. */
static void sctp_bad_init_ack(sctp_call* c, const sctp_peerinit* p) {
  u32 t          = p->tag ? 0 : SCTP_E_ON_ABORT_TAG;
  c->s->peer_tag = p->tag ? p->tag : c->s->my_tag;
  sctp_fail(c, SCTP_E_INVALID | t, wired_span_of(0, 0), SCTP_DOWN_ERROR);
}

static int sctp_init_ack_dead(const sctp_peerinit* p) {
  return (!p->tag | !p->os | !p->mis | p->host) != 0;
}

int sctp_on_init_ack(sctp_call* c, const sctp_chunk* k) {
  sctp_peerinit p;
  (void)sctp_parse_init(k->body, &p); /* the length was checked */
  if (sctp_init_ack_dead(&p)) {
    sctp_bad_init_ack(c, &p);
  } else if (sctp_init_bad(&p)) {
    sctp_refuse(c, p.tag, SCTP_E_INVALID);
  } else {
    sctp_take_init_ack(c, &p);
  }
  return 0;
}
