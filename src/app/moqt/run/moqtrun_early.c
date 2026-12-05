#include "app/moqt/run/moqtrun_impl.h"

static int moqtrun_early_room(const wired_moqtrun_peer* p, usz n);
static int moqtrun_early_wanted(
    const wired_moqt_hub* hub, wired_moqtrun_peer* p, wired_span data);
static void moqtrun_early_stash(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    u64                 sid,
    wired_span          data,
    int                 fin);
static u32  moqtrun_unkept_code(wired_span data);
static int  moqtrun_early_is(const wired_moqtrun_peer* p, u64 sid);
static int  moqtrun_fresh_unknown(u64 sid, wired_span data);
static void moqtrun_fresh_subgroup_relay(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    u64                 stream_id,
    wired_span          data,
    int                 fin);
static void moqtrun_fresh_subgroup_go(
    wired_moqt_hub*      hub,
    wired_moqtrun_peer*  p,
    wired_moqtrun_track* track,
    u64                  stream_id,
    wired_span           data,
    usz                  whole_end,
    int                  fin);

static int moqtrun_early_room(const wired_moqtrun_peer* p, usz n) {
  return p->early_n + n <= WIRED_MOQTRUN_EARLY_BUF;
}

int moqtrun_early_free(const wired_moqtrun_peer* p, usz n) {
  return p->early_n == 0 && moqtrun_early_room(p, n);
}

/* 1 iff a fresh stream no track claims is kept: none is kept yet, it
 * fits, p has an unanswered upstream SUBSCRIBE and the alias is unknown. */
static int moqtrun_early_wanted(
    const wired_moqt_hub* hub, wired_moqtrun_peer* p, wired_span data) {
  return moqtrun_early_free(p, data.n) && moqtrun_up_pending_for(hub, p->wt) &&
         moqtrun_early_alias_unknown(p, data);
}

void moqtrun_early_put(
    wired_moqtrun_peer* p, u64 sid, wired_span data, int fin) {
  bytes_memcpy(p->early + p->early_n, data.p, data.n);
  p->early_n += data.n;
  p->early_sid = sid;
  p->early_fin = fin;
}

static void moqtrun_early_stash(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    u64                 sid,
    wired_span          data,
    int                 fin) {
  if (moqtrun_early_wanted(hub, p, data)) {
    moqtrun_early_put(p, sid, data, fin);
    return;
  }
  /* the slot is busy, or no use; a PADDING stream (draft-19 3.4) is
   * only ignored, never stopped */
  moqtrun_sink_add(hub, p, sid, fin, moqtrun_unkept_code(data));
}

/* The STOP_SENDING code for a fresh stream nothing keeps. */
static u32 moqtrun_unkept_code(wired_span data) {
  usz at = 0;
  return moqdata_classify(data, &at) == MOQDATA_STREAM_PADDING
             ? MOQTRUN_SINK_NO_STOP
             : MOQTRUN_RESET_EXCESSIVE_LOAD;
}

static int moqtrun_early_is(const wired_moqtrun_peer* p, u64 sid) {
  return p->early_n != 0 && p->early_sid == sid;
}

/* A later delivery of the kept stream follows it; one that does not fit
 * drops the stream (its rest sinks). 1 when sid is the kept stream. */
int moqtrun_early_more(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    u64                 sid,
    wired_span          data,
    int                 fin) {
  if (!moqtrun_early_is(p, sid)) {
    return 0;
  }
  if (moqtrun_early_room(p, data.n)) {
    moqtrun_early_put(p, sid, data, fin);
  } else {
    p->early_n = 0;
    moqtrun_sink_add(hub, p, sid, fin, MOQTRUN_RESET_EXCESSIVE_LOAD);
  }
  return 1;
}

/* The kept stream was reset: nothing of it is relayed. */
void moqtrun_early_drop(wired_moqtrun_peer* p, u64 sid) {
  if (moqtrun_early_is(p, sid)) {
    p->early_n = 0;
  }
}

/* A fresh SUBGROUP stream: either relayed whole as one-shot streams
 * (its FIN arrived with the data -- nothing more will follow, so a torn
 * tail has no continuation either and rides along harmlessly) or a
 * keep-open relay entry starts for the rounds still to come
 * (moqtrun_relay_start, which holds the tail back as the first
 * fragment). */
static void moqtrun_fresh_subgroup_relay(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    u64                 stream_id,
    wired_span          data,
    int                 fin) {
  usz                  whole_end = 0;
  wired_moqtrun_track* track =
      moqtrun_resolve_fresh_stream_track(hub, p, data, &whole_end, fin);
  if (!track) {
    moqtrun_early_stash(hub, p, stream_id, data, fin);
    return;
  }
  moqtrun_fresh_subgroup_go(hub, p, track, stream_id, data, whole_end, fin);
}

/* The relay of a fresh stream whose head resolved to track -- none when a
 * hook closed p while its Objects decoded (wired_moqt_close). */
static void moqtrun_fresh_subgroup_go(
    wired_moqt_hub*      hub,
    wired_moqtrun_peer*  p,
    wired_moqtrun_track* track,
    u64                  stream_id,
    wired_span           data,
    usz                  whole_end,
    int                  fin) {
  if (p->closing) {
    return;
  }
  track->up_streams++; /* checked against PUBLISH_DONE's Stream Count */
  if (fin) {
    moqtrun_relay_object_cut(hub, track, data);
    return;
  }
  whole_end = moqtrun_gone_head_cut(hub, track, data, whole_end);
  moqtrun_relay_start(hub, track, p, stream_id, data, whole_end);
}

/* 1 iff sid is unidirectional (RFC 9000 2.1: bit 0x2) and data opens
 * with a Stream Type none of FETCH_HEADER, SUBGROUP_HEADER, SETUP or
 * PADDING (draft-19 3.4 Table 3). A bidi stream is a request stream,
 * never typed this way. */
static int moqtrun_fresh_unknown(u64 sid, wired_span data) {
  usz at = 0;
  return (sid & 2) && moqdata_classify(data, &at) == MOQDATA_STREAM_UNKNOWN;
}

/* A publisher stream seen for the first time: an unknown Stream Type
 * closes the session (draft-18/19 3.4, draft-22 6.4.1: "MUST close the
 * session", PROTOCOL_VIOLATION via moqsess), an inbound fetch stream
 * routes by its Request ID, a SUBGROUP stream resolves its track from
 * the header and relays. Padding streams and unknown Track Aliases are
 * discarded. */
void moqtrun_dispatch_fresh_stream(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    u64                 stream_id,
    wired_span          data,
    int                 fin) {
  if (moqtrun_fresh_unknown(stream_id, data)) {
    moqtrun_sess_fault(hub, p, MOQSESS_EV_UNKNOWN_UNI);
    return;
  }
  if (moqtrun_fresh_fetch_stream(hub, p, stream_id, data, fin)) {
    return;
  }
  moqtrun_fresh_subgroup_relay(hub, p, stream_id, data, fin);
}

/* The kept stream is a fetch data stream whose header was cut: it is
 * classified again with what arrived (moqtrun_fetch_hdr_keep). */
void moqtrun_early_refetch(wired_moqt_hub* hub, wired_moqtrun_peer* p) {
  usz at = 0;
  if (moqdata_classify(wired_span_of(p->early, p->early_n), &at) ==
      MOQDATA_STREAM_FETCH) {
    moqtrun_early_replay(hub, p);
  }
}

/* An upstream SUBSCRIBE_OK claimed a track of p: the kept stream replays
 * as fresh -- relayed when its alias is now known, else kept again for a
 * later OK (moqtrun_early_stash copies it onto itself). */
void moqtrun_early_replay(wired_moqt_hub* hub, wired_moqtrun_peer* p) {
  usz n = p->early_n;
  if (!n) {
    return;
  }
  p->early_n = 0;
  moqtrun_dispatch_fresh_stream(
      hub, p, p->early_sid, wired_span_of(p->early, n), p->early_fin);
}

/* sid is the hub's own, opened control stream (the legacy bidi the
 * client writes back on; a failed open never aliases a client id). */
int moqtrun_rx_is_own_ctl(const wired_moqtrun_peer* p, u64 sid) {
  return p->ctl_opened && sid == p->control_stream_id;
}

/* draft-19 3.3: control streams stay open for the session's life -- a
 * transport-level end (FIN, RESET_STREAM, STOP_SENDING) of either one
 * closes the session with PROTOCOL_VIOLATION. */
void moqtrun_ctl_gone(wired_moqt_hub* hub, wired_moqtrun_peer* p) {
  moqtrun_sess_fault(hub, p, MOQSESS_EV_CTRL_CLOSED);
}

/* Session close code of each moqsess close reason (MOQSESS_CLOSE_*,
 * draft-19 3.5). */
static const u32 moqtrun_sess_codes[] = {
    WIRED_MOQTRUN_CLOSE_NO_ERROR,           /* NONE */
    WIRED_MOQTRUN_CLOSE_PROTOCOL_VIOLATION, /* PROTOCOL_VIOLATION */
    WIRED_MOQTRUN_CLOSE_INVALID_REQUEST_ID, /* INVALID_REQUEST_ID */
    WIRED_MOQTRUN_CLOSE_GOAWAY_TIMEOUT,     /* GOAWAY_TIMEOUT */
    WIRED_MOQTRUN_CLOSE_NO_ERROR,           /* NO_ERROR */
};

/* Close class of each moqsess event whose reason is PROTOCOL_VIOLATION
 * (MOQSESS_EV_*): draft-23 6.3 CLOSED_CONTROL_STREAM, 6.4.1
 * INVALID_STREAM_HEADER, 9 / 9.2 UNEXPECTED_MESSAGE for an unknown or
 * out-of-place message, a second control stream / SETUP / GOAWAY (12.2
 * "more times than allowed"), 9.2 ROLE_VIOLATION for a New
 * Session URI sent to the server. */
static const u8 moqtrun_sess_ev_cc[] = {
    MOQTRUN_CC_PV,         /* SENT_SETUP */
    MOQTRUN_CC_PV,         /* RECV_SETUP */
    MOQTRUN_CC_CTL_CLOSED, /* CTRL_CLOSED */
    MOQTRUN_CC_STREAM_HDR, /* UNKNOWN_UNI */
    MOQTRUN_CC_UNEXPECTED, /* SECOND_CTRL */
    MOQTRUN_CC_UNEXPECTED, /* MALFORMED_CTRL */
    MOQTRUN_CC_PV,         /* SEND_GOAWAY */
    MOQTRUN_CC_UNEXPECTED, /* RECV_GOAWAY */
    MOQTRUN_CC_ROLE,       /* RECV_GOAWAY_BAD_URI */
    MOQTRUN_CC_PV,         /* GOAWAY_TIMEOUT */
    MOQTRUN_CC_UNEXPECTED, /* BAD_FIRST */
    MOQTRUN_CC_PV,         /* BAD_REQUEST_ID */
};

/* Session close code of moqsess close reason r reached on event ev: a
 * PROTOCOL_VIOLATION takes ev's class in p's draft. */
static u32 moqtrun_sess_code(
    const wired_moqtrun_peer* p, int r, moqsess_event ev) {
  if (r != MOQSESS_CLOSE_PROTOCOL_VIOLATION) {
    return moqtrun_sess_codes[r];
  }
  return moqtrun_cc_code(p->ver, (moqtrun_cc)moqtrun_sess_ev_cc[ev]);
}

/* Feeds ev to p's session machine (moqsess) and closes the session with
 * the code its close reason maps to. */
void moqtrun_sess_fault(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, moqsess_event ev) {
  int r = moqsess_step(&p->sess, ev);
  moqtrun_close_with(hub, p, moqtrun_sess_code(p, r, ev));
}
