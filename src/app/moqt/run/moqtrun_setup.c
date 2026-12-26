#include "app/moqt/run/moqtrun_impl.h"

static void moqtrun_impl_copy(wired_moqtrun_peer* p, const moqctl_setup* m);
static void moqtrun_setup_accept(wired_moqtrun_peer* p, const moqctl_setup* m);
static int  moqtrun_setup_refused(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    wired_span          body,
    moqctl_setup*       m);
static void moqtrun_dispatch_setup(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body);
static void moqtrun_dispatch_pub_notify(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body);
static void moqtrun_dispatch_skip(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body);

static void moqtrun_impl_copy(wired_moqtrun_peer* p, const moqctl_setup* m) {
  usz n = (usz)u64_min(m->implementation.n, WIRED_MOQTRUN_IMPL_MAX);
  if (!m->has_implementation) {
    return;
  }
  bytes_memcpy(p->peer_impl, m->implementation.p, n);
  p->peer_impl_len = n;
  p->peer_has_impl = 1;
}

/* draft-23 9.1.8: the default 65535 unless the client's SETUP said more. */
static u64 moqtrun_peer_max_ctl_of(const moqctl_setup* m) {
  return m->has_max_ctl_size ? m->max_ctl_size : MOQCTL_MAX_MSG_LEN;
}

/* Records the accepted client SETUP: the stream it rode becomes the
 * client control stream, its MOQT_IMPLEMENTATION is copied, and the
 * session machine advances (3.3: Established once both sides' SETUP are
 * done). */
static void moqtrun_setup_accept(wired_moqtrun_peer* p, const moqctl_setup* m) {
  p->peer_ctl_set       = 1;
  p->peer_ctl_stream_id = p->rx_sid;
  p->setup_recv         = 1;
  p->peer_max_rngf      = m->max_filter_ranges;
  p->peer_max_upd       = m->max_request_updates;
  p->peer_max_ctl       = moqtrun_peer_max_ctl_of(m);
  moqtrun_impl_copy(p, m);
  moqsess_step(&p->sess, MOQSESS_EV_RECV_SETUP);
}

/* Ranges an upstream FETCH to p may carry: its MAX_FILTER_RANGES, on a
 * draft with Range Filters at all (draft-22 9.1.6, draft-19 10.4). */
u64 moqtrun_peer_max_rngf(const wired_moqtrun_peer* p) {
  return (moqver_caps(p->ver) & MOQVER_CAP_RANGE_FILTERS) ? p->peer_max_rngf
                                                          : 0;
}

/* REQUEST_UPDATEs the hub may have unanswered on one of p's request
 * streams: MOQTRUN_UPD_OUT_MAX, or p's lower MAX_REQUEST_UPDATES on a
 * draft that has it (draft-22 9.1.7, draft-19 10.3.1.7; 0 sets no limit). */
u64 moqtrun_upd_limit(const wired_moqtrun_peer* p) {
  u64 max = moqver_caps(p->ver) & MOQVER_CAP_MAX_REQUEST_UPDATES
                ? p->peer_max_upd
                : 0;
  return max ? u64_min(max, MOQTRUN_UPD_OUT_MAX) : MOQTRUN_UPD_OUT_MAX;
}

/* 1 when the client's SETUP body closed the session: it does not decode
 * (moqtrun_setup_take_code) or the app's admission refused it. */
static int moqtrun_setup_refused(
    wired_moqt_hub*     hub,
    wired_moqtrun_peer* p,
    wired_span          body,
    moqctl_setup*       m) {
  u32 code = moqtrun_setup_take_code(hub, p, body, m);
  if (code) {
    moqtrun_close_with(hub, p, code);
    return 1;
  }
  return moqtrun_admit_refused(hub, p, m);
}

/* draft-19 3.3/10.4: the client's SETUP, on whichever stream 3.3's
 * leniency lets it arrive. Never reached via a request stream --
 * moqtrun_req_allowed rejects SETUP there first. */
static void moqtrun_dispatch_setup(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  moqctl_setup m;
  (void)peer_idx;
  if (moqtrun_setup_second(p)) {
    moqtrun_second_ctl(hub, p);
    return;
  }
  if (moqtrun_setup_refused(hub, p, body, &m)) {
    return;
  }
  moqtrun_setup_accept(p, &m);
  moqtss_negotiate(hub, p, &m); /* SSTS (moqtssts_run.c) */
  moqtrun_ctl_open(hub, p); /* the SETUP admit held back (moqtrun_ctl_wait) */
}

/* draft-22 9.10: PUBLISH_STATE_NOTIFY rides a subscription's request
 * stream and only from its publisher -- the follow-on gate
 * (moqtrun_req_pub_follow) already admits it there, unanswered. Anywhere
 * else (the control stream lands here with no request; a subscriber's or
 * another request's stream never reaches this handler) the session
 * closes with PROTOCOL_VIOLATION. */
static void moqtrun_dispatch_pub_notify(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  (void)peer_idx;
  if (p->req) {
    moqtrun_largest_note(
        p, moqtrun_pubdone_track_of(p, p->req->request_id), body);
    return;
  }
  moqtrun_close_cc(hub, p, MOQTRUN_CC_UNEXPECTED);
}

/* A message with no request to refuse: consumed by its Length, no reply. */
static void moqtrun_dispatch_skip(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  (void)hub;
  (void)p;
  (void)peer_idx;
  (void)body;
}

/* First-type table (draft table in ctl.h's peek_type doc): only PUBLISH,
 * SUBSCRIBE, FETCH, TRACK_STATUS, PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE and
 * SUBSCRIBE_TRACKS (and REQUEST_UPDATE of a SUBSCRIBE) are implemented;
 * every other First type this hub can see on a fresh request stream gets
 * NOT_SUPPORTED. GOAWAY is not a First type but may legally appear
 * mid-stream, so it is routed the same table for request-stream dispatch
 * below. */
static const struct {
  u64            type;
  moqtrun_ctl_fn fn;
} moqtrun_ctl_table[] = {
    {MOQCTL_T_SETUP, moqtrun_dispatch_setup},
    {MOQCTL_T_PUBLISH, moqtrun_dispatch_publish},
    {MOQCTL_T_SUBSCRIBE, moqtrun_dispatch_subscribe},
    {MOQFETCH_T_FETCH, moqtrun_dispatch_fetch},
    {MOQNS_T_PUBLISH_NAMESPACE, moqtrun_dispatch_publish_ns},
    {MOQNS_T_SUBSCRIBE_NAMESPACE, moqtrun_dispatch_subscribe_ns},
    {MOQCTL_T_SUBSCRIBE_TRACKS, moqtrun_dispatch_subscribe_tracks},
    {MOQTSTAT_T_TRACK_STATUS, moqtrun_handle_tstat},
    {MOQTSTAT_T_REQUEST_UPDATE, moqtrun_handle_update},
    {MOQCTL_T_GOAWAY, moqtrun_dispatch_goaway},
    {MOQCTL_T_PUBLISH_STATE_NOTIFY, moqtrun_dispatch_pub_notify},
    /* draft SS10 known non-request messages this hub does not implement:
     * nothing carries a Request ID to answer, so they are skipped. */
    {MOQNS_T_NAMESPACE, moqtrun_dispatch_skip},
    {MOQNS_T_NAMESPACE_DONE, moqtrun_dispatch_skip},
    {MOQCTL_T_PUBLISH_SKIPPED, moqtrun_dispatch_skip},
    {MOQFETCH_T_FETCH_OK, moqtrun_dispatch_skip},
    {MOQCTL_T_PUBLISH_DONE, moqtrun_dispatch_pub_done},
    /* answers to the hub's REQUEST_UPDATE on a PUBLISH (moqtrun_pubupd.c) */
    {MOQCTL_T_REQUEST_OK, moqtrun_dispatch_upd_ok},
    {MOQCTL_T_REQUEST_ERROR, moqtrun_dispatch_upd_err},
};

moqtrun_ctl_fn moqtrun_ctl_lookup(u64 type) {
  for (usz i = 0; i < MOQTRUN_CTL_TABLE_N; i++) {
    if (moqtrun_ctl_table[i].type == type) {
      return moqtrun_ctl_table[i].fn;
    }
  }
  return moqtrun_dispatch_not_supported;
}

/* Drops the replies p's streams still have queued (the pending slots):
 * none may go out once the session is closed. */
static void moqtrun_peer_drop_queued(
    wired_moqt_hub* hub, wired_moqtrun_peer* p) {
  p->send_lens[p->armed_idx ^ 1] = 0;
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_REQS; i++) {
    wired_moqtrun_req* q = &hub->reqs[i];
    if (q->wt == p->wt) {
      q->send_lens[q->armed_idx ^ 1] = 0;
    }
  }
}

/* Closes p's session with code and reason, after which nothing more is
 * sent on it; 0 when the io table has no close_session. */
int moqtrun_peer_close_r(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, u32 code, wired_span reason) {
  if (p->closing) {
    return 0; /* the first close's code and reason stand */
  }
  if (!hub->io.close_session) {
    return 0;
  }
  hub->io.close_session(p->wt, code, reason);
  p->closing = 1;
  moqtrun_peer_drop_queued(hub, p);
  return 1;
}

/* moqtrun_peer_close_r with an empty reason. */
int moqtrun_peer_close(wired_moqt_hub* hub, wired_moqtrun_peer* p, u32 code) {
  return moqtrun_peer_close_r(hub, p, code, wired_span_of(0, 0));
}

/* Closes p's session with code. Every later byte of the stream being
 * handled is discarded (its skip never runs out). An io table without
 * close_session skips the message by its Length instead and keeps the
 * stream alive. */
void moqtrun_close_with(wired_moqt_hub* hub, wired_moqtrun_peer* p, u32 code) {
  moqtrun_close_with_r(hub, p, code, wired_span_of(0, 0));
}

/* moqtrun_close_with with a reason; 1 when the close went out. */
int moqtrun_close_with_r(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, u32 code, wired_span reason) {
  wired_moqtrun_ctl_asm* a = moqtrun_cur_asm(p);
  if (!moqtrun_peer_close_r(hub, p, code, reason)) {
    return 0;
  }
  moqtrun_asm_drop(a);
  return 1;
}

/* draft SS10: an unknown message type MUST close the session; SS3.5
 * PROTOCOL_VIOLATION is the code (moqsess EV_MALFORMED_CTRL). */
void moqtrun_dispatch_close(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  (void)peer_idx;
  (void)body;
  moqtrun_sess_fault(hub, p, MOQSESS_EV_MALFORMED_CTRL);
}

/* A message only the other role may send: ROLE_VIOLATION (draft-23
 * 12.2; PROTOCOL_VIOLATION before). */
void moqtrun_dispatch_role(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  (void)peer_idx;
  (void)body;
  moqtrun_close_cc(hub, p, MOQTRUN_CC_ROLE);
}

/* draft-19 3.3: a request stream whose first message is no request type
 * closes the session PROTOCOL_VIOLATION (moqsess EV_BAD_FIRST). */
void moqtrun_dispatch_bad_first(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  (void)peer_idx;
  (void)body;
  moqtrun_sess_fault(hub, p, MOQSESS_EV_BAD_FIRST);
}

moqtrun_ctl_fn moqtrun_ctl_route(int peek, u64 type) {
  if (peek == MOQCTL_UNKNOWN_TYPE) {
    return moqtrun_dispatch_close;
  }
  return moqtrun_ctl_lookup(type);
}
