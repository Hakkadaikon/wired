#include "app/webrtc/sctp/sctp_impl.h"

/* The peer asks us to reset outgoing streams: RFC 6525 5.2.3. They are
 * reset once what is queued on them was sent, by a request of ours that
 * names the peer's and copies its streams (5.1.2 A4). */

/* ---- which streams ---- */

/* Our side of t is at 0 already, or about to be. */
static int sctp_out_resets(const sctp_stream* t) {
  return !t || !(t->out | t->uout | t->pend) || (t->fl & SCTP_ST_RST_SENT);
}

static int sctp_out_all_reset(const sctp* s) {
  for (usz i = 0; i < s->nstrm; i++) {
    if (!sctp_out_resets(&s->strm[i])) {
      return 0;
    }
  }
  return 1;
}

/* No list means every stream. */
static int sctp_ask_idle_listed(const sctp* s, wired_span sids) {
  for (usz i = 0; i < sids.n; i += 2) {
    if (!sctp_out_resets(sctp_stream_find(s, be_get_be16(sids.p + i)))) {
      return 0;
    }
  }
  return 1;
}

static int sctp_ask_idle(const sctp* s, wired_span sids) {
  return sids.n ? sctp_ask_idle_listed(s, sids) : sctp_out_all_reset(s);
}

static int sctp_ask_known(const sctp* s, wired_span sids) {
  for (usz i = 0; i < sids.n; i += 2) {
    if (be_get_be16(sids.p + i) >= s->out_streams) {
      return 0;
    }
  }
  return 1;
}

/* ---- taking the request ---- */

static int sctp_ask_list(sctp* s, wired_span sids) {
  for (usz i = 0; i < sids.n; i += 2) {
    sctp_stream* t = sctp_stream_get(s, be_get_be16(sids.p + i));
    if (!t) {
      return 0;
    }
    t->fl |= SCTP_ST_ASKED;
    s->ask_sid[i / 2] = t->sid;
  }
  s->ask_nsid = (u16)(sids.n / 2);
  return 1;
}

static int sctp_ask_every(sctp* s) {
  sctp_streams_flag(s, 0, 0, SCTP_ST_ASKED);
  s->ask_nsid = 0;
  return SCTP_ASK_ALL;
}

/* No room to track every stream of the list: none of it is done. */
static u32 sctp_ask_deny(sctp* s) {
  sctp_streams_flag(s, 0, SCTP_ST_ASKED, 0);
  return SCTP_R_DENIED;
}

static int sctp_ask_mark(sctp* s, wired_span sids) {
  if (!sids.n) {
    return sctp_ask_every(s);
  }
  return sids.n <= sizeof s->ask_sid && sctp_ask_list(s, sids);
}

/* The application's calls may take entries of the table, but not these. */
static void sctp_ask_tell(sctp_call* c) {
  for (usz i = 0; i < c->s->nstrm; i++) {
    if (c->s->strm[i].fl & SCTP_ST_ASKED) {
      c->io->on_reset_ask(c->io->ctx, c->s->strm[i].sid);
    }
  }
}

static int sctp_ask_holds(const sctp_stream* t) {
  return (t->fl & SCTP_ST_ASKED) && t->pend;
}

static int sctp_ask_queued(const sctp* s) {
  for (usz i = 0; i < s->nstrm; i++) {
    if (sctp_ask_holds(&s->strm[i])) {
      return 1;
    }
  }
  return 0;
}

static u32 sctp_ask_result(const sctp* s) {
  return s->rst_sent || sctp_ask_queued(s) ? SCTP_R_PROGRESS : SCTP_R_SILENT;
}

/* Our own request goes out with this very call, or the peer is told to
 * wait for it. With all streams, one that on_reset_ask made use of for the
 * first time is added. */
static u32 sctp_ask_take(sctp_call* c, wired_span sids) {
  sctp* s = c->s;
  if (!sctp_ask_mark(s, sids)) {
    return sctp_ask_deny(s);
  }
  /* nothing new is queued on them from here on */
  sctp_streams_flag(s, SCTP_ST_ASKED, 0, SCTP_ST_RST_WANT);
  sctp_ask_tell(c);
  s->ask     = sids.n ? SCTP_ASK_SOME : sctp_ask_every(s);
  s->ask_seq = s->rst_peer - 1;
  return sctp_ask_result(s);
}

u32 sctp_req_in(sctp_call* c, wired_span p) {
  wired_span sids = bytes_sub(p, 8, p.n);
  if (!sctp_ask_known(c->s, sids)) {
    return SCTP_R_WRONG_SSN;
  }
  return sctp_ask_idle(c->s, sids) ? SCTP_R_NOTHING : sctp_ask_take(c, sids);
}

/* ---- answering it ---- */

static void sctp_ask_go(sctp* s) {
  sctp_streams_flag(
      s, SCTP_ST_ASKED, SCTP_ST_ASKED | SCTP_ST_RST_WANT, SCTP_ST_RST_SENT);
  bytes_memcpy(s->rst_sid, s->ask_sid, sizeof s->rst_sid);
  s->rst_nsid                = s->ask_nsid;
  s->rst_ack                 = s->ask_seq;
  s->rst_res[s->ask_seq % 2] = SCTP_R_DONE;
  s->ask                     = SCTP_ASK_NONE;
}

int sctp_ask_begin(sctp* s) {
  if (!s->ask || sctp_ask_queued(s)) {
    return 0;
  }
  sctp_ask_go(s);
  return 1;
}
