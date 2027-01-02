#include "app/webrtc/sctp/sctp_impl.h"

/* The peer's requests: RFC 6525 5.2.1 to 5.2.6. */

#define SCTP_RST_AHEAD 16

/* 5.2.1: a request seen before gets the answer it got before. */
static u32 sctp_req_again(const sctp* s, u32 seq) {
  u32 back = s->rst_peer - seq;
  return back == 1 || back == 2 ? s->rst_res[seq % 2] : SCTP_R_BAD_SEQ;
}

/* A new request whose turn has not come: an earlier one is unfinished, was
 * lost or was overtaken. pion has several in flight despite 5.1.1 and
 * gives up on any result but 6, which makes it repeat them in order. */
u32 sctp_req_other(const sctp* s, u32 seq) {
  return seq - s->rst_peer <= SCTP_RST_AHEAD ? SCTP_R_PROGRESS
                                             : sctp_req_again(s, seq);
}

static int sctp_sids_ok(const sctp* s, wired_span sids) {
  for (usz i = 0; i < sids.n; i += 2) {
    if (be_get_be16(sids.p + i) >= s->in_streams) {
      return 0;
    }
  }
  return 1;
}

/* No list means every stream with state; the others are at 0 anyway. */
static void sctp_defer_all(sctp* s) {
  for (usz i = 0; i < s->nstrm; i++) {
    s->strm[i].fl |= SCTP_ST_DEFER;
  }
}

/* No room to track every stream of the list: none of it is done. */
static u32 sctp_defer_deny(sctp* s) {
  for (usz i = 0; i < s->nstrm; i++) {
    s->strm[i].fl &= (u8)~SCTP_ST_DEFER;
  }
  return SCTP_R_DENIED;
}

static int sctp_defer_listed(sctp* s, wired_span sids) {
  for (usz i = 0; i < sids.n; i += 2) {
    sctp_stream* t = sctp_stream_get(s, be_get_be16(sids.p + i));
    if (!t) {
      return 0;
    }
    t->fl |= SCTP_ST_DEFER;
  }
  return 1;
}

static int sctp_defer_mark(sctp* s, wired_span sids) {
  if (sids.n) {
    return sctp_defer_listed(s, sids);
  }
  sctp_defer_all(s);
  return 1;
}

static u32 sctp_defer_start(sctp_call* c, u32 last) {
  c->s->defer     = 1;
  c->s->defer_tsn = last;
  if (sctp_tsn_lt(c->s->rx_cum, last)) {
    return SCTP_R_PROGRESS;
  }
  sctp_rst_perform(c);
  return SCTP_R_DONE;
}

/* 5.2.2. E1: it also acknowledges our request when it names it. */
static u32 sctp_req_out_run(sctp_call* c, wired_span sids, u32 last) {
  if (!sctp_sids_ok(c->s, sids)) {
    return SCTP_R_WRONG_SSN;
  }
  return sctp_defer_mark(c->s, sids) ? sctp_defer_start(c, last)
                                     : sctp_defer_deny(c->s);
}

u32 sctp_req_out(sctp_call* c, wired_span p) {
  if (sctp_rst_named(c->s, be_get_be32(p.p + 8))) {
    sctp_rst_done(c, SCTP_R_DONE);
  }
  return sctp_req_out_run(c, bytes_sub(p, 16, p.n), be_get_be32(p.p + 12));
}

/* Our side of sid is at 0 already, or about to be. */
static int sctp_out_resets(const sctp* s, u16 sid) {
  const sctp_stream* t = sctp_stream_find(s, sid);
  return !t || t->out == 0 || (t->fl & SCTP_ST_RST_SENT);
}

/* 5.2.3: resets of our streams are ours to start, so a request is refused
 * unless there is nothing left to do. */
static int sctp_out_all_reset(const sctp* s, wired_span sids) {
  for (usz i = 0; i < sids.n; i += 2) {
    if (!sctp_out_resets(s, be_get_be16(sids.p + i))) {
      return 0;
    }
  }
  return sids.n > 0;
}

u32 sctp_req_in(sctp_call* c, wired_span p) {
  return sctp_out_all_reset(c->s, bytes_sub(p, 8, p.n)) ? SCTP_R_NOTHING
                                                        : SCTP_R_DENIED;
}

u32 sctp_req_denied(sctp_call* c, wired_span p) {
  (void)c;
  (void)p;
  return SCTP_R_DENIED;
}
