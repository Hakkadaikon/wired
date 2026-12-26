#include "app/moqt/run/moqtrun_impl.h"

static int moqtrun_peer_has_track(
    const wired_moqtrun_peer* p, const wired_moqtrun_track* t);
static wired_wt_session* moqtrun_track_wt(
    const wired_moqt_hub* hub, const wired_moqtrun_track* t);
static int moqtrun_pub_req_kind(const wired_moqtrun_req* q);
static int moqtrun_pub_req_of(
    const wired_moqtrun_req* q, const wired_wt_session* s, u64 rid);
static int moqtrun_track_forwards(const wired_moqtrun_track* t);
static int moqtrun_track_wants(
    const wired_moqt_hub* hub, const wired_moqtrun_track* t);
static int moqtrun_pub_resume_due(
    const wired_moqt_hub* hub, const wired_moqtrun_track* t);
static wired_moqtrun_req* moqtrun_pub_live_req(
    wired_moqt_hub* hub, const wired_moqtrun_track* t);
static void moqtrun_pub_unpause(
    wired_moqt_hub* hub, wired_moqtrun_req* q, wired_moqtrun_track* t);
static int moqtrun_upd_answer_ok(const wired_moqtrun_peer* p);

/* ===== the hub's REQUEST_UPDATEs on a publisher's PUBLISH stream =====
 * draft-18/19 10.9, draft-22 9.5: "A subscriber can also send
 * REQUEST_UPDATE to modify parameters of a subscription established with
 * PUBLISH"; its receiver answers each with exactly one REQUEST_OK or
 * REQUEST_ERROR on that stream. The hub sends one to resume a paused
 * PUBLISH (draft-22 7.6) and to relay NEW_GROUP_REQUEST (draft-18
 * 10.2.13, moqtrun_ngr.c).
 * shortcut: only a PUBLISH on its own request stream; one on a legacy
 * single-bidi control stream gets none. */

/* t is one of p's track slots (addresses, as moqtrun_peer_owns). */
static int moqtrun_peer_has_track(
    const wired_moqtrun_peer* p, const wired_moqtrun_track* t) {
  return (usz)t - (usz)p->tracks < sizeof p->tracks;
}

/* The session publishing t, 0 for a hub track. */
static wired_wt_session* moqtrun_track_wt(
    const wired_moqt_hub* hub, const wired_moqtrun_track* t) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    if (moqtrun_peer_has_track(&hub->peers[i], t)) {
      return hub->peers[i].wt;
    }
  }
  return 0;
}

/* A live client-opened PUBLISH stream. */
static int moqtrun_pub_req_kind(const wired_moqtrun_req* q) {
  return q->in_use && q->kind == MOQCTL_T_PUBLISH && !q->pub_origin_rid;
}

static int moqtrun_pub_req_of(
    const wired_moqtrun_req* q, const wired_wt_session* s, u64 rid) {
  return moqtrun_pub_req_kind(q) && q->wt == s && q->request_id == rid;
}

/* The request stream of the PUBLISH that claimed t, else 0. */
wired_moqtrun_req* moqtrun_pub_req(
    wired_moqt_hub* hub, const wired_moqtrun_track* t) {
  wired_wt_session* s = moqtrun_track_wt(hub, t);
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_REQS; i++) {
    if (moqtrun_pub_req_of(&hub->reqs[i], s, t->request_id)) {
      return &hub->reqs[i];
    }
  }
  return 0;
}

/* msg (empty: it did not encode) queued whole on q. */
static int moqtrun_pubupd_put(wired_moqtrun_req* q, wired_span msg) {
  return msg.n && moqtrun_req_queue(q, msg);
}

/* REQUEST_UPDATE {params} queued on PUBLISH stream q; 0, with nothing
 * counted, when it could not be encoded or q's queue is full. It goes out with
 * q's next flush (moqtrun_req_settle). */
int moqtrun_pubupd_send(
    wired_moqt_hub* hub, wired_moqtrun_req* q, const moqctl_params* params) {
  u8                  msg[WIRED_MOQTRUN_CTL_REPLY_MAX];
  wired_moqtrun_peer* pp = moqtrun_find_by_wt(hub, q->wt);
  usz                 n = pp ? moqtrun_upd_msg(pp, params, msg, sizeof msg) : 0;
  if (!moqtrun_pubupd_put(q, wired_span_of(msg, n))) {
    return 0;
  }
  pp->request_id_next += 2;
  q->upd_out++;
  return 1;
}

/* Some Established downstream subscription of t is not paused. */
static int moqtrun_track_forwards(const wired_moqtrun_track* t) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SUBS; i++) {
    if (moqtrun_sub_forwards(&t->subs[i])) {
      return 1;
    }
  }
  return 0;
}

/* Someone needs t unpaused: a forwarding subscription (draft-22 7.6) or
 * a request waiting for a Largest (draft-23 7.5, moqtrun_resume_wait). */
static int moqtrun_track_wants(
    const wired_moqt_hub* hub, const wired_moqtrun_track* t) {
  return moqtrun_track_forwards(t) || moqtrun_resume_waiting(hub, t);
}

static int moqtrun_pub_resume_due(
    const wired_moqt_hub* hub, const wired_moqtrun_track* t) {
  return t && t->pub_paused && moqtrun_track_wants(hub, t);
}

/* One more REQUEST_UPDATE fits beside the upd_out unanswered ones of a
 * request stream of wt's (moqtrun_upd_limit). */
int moqtrun_upd_room(wired_moqt_hub* hub, wired_wt_session* wt, u8 upd_out) {
  const wired_moqtrun_peer* pp = moqtrun_find_by_wt(hub, wt);
  return pp && upd_out < moqtrun_upd_limit(pp);
}

static int moqtrun_pub_can_unpause(
    wired_moqt_hub* hub, const wired_moqtrun_req* q) {
  return q && q->live && moqtrun_upd_room(hub, q->wt, q->upd_out);
}

/* t's PUBLISH stream, once the hub answered the PUBLISH there (an unpause
 * never goes out ahead of its REQUEST_OK) and it has room for an update;
 * without room t stays paused until the next answer
 * (moqtrun_dispatch_upd_ok). */
static wired_moqtrun_req* moqtrun_pub_live_req(
    wired_moqt_hub* hub, const wired_moqtrun_track* t) {
  wired_moqtrun_req* q = moqtrun_pub_req(hub, t);
  return moqtrun_pub_can_unpause(hub, q) ? q : 0;
}

/* FORWARD 1 on t's PUBLISH stream q; once it is queued t is no longer
 * paused but its unpause is outstanding until the q->upd_out-th answer
 * from now (one that was not queued leaves t paused, and the tick asks
 * again). */
static void moqtrun_pub_unpause(
    wired_moqt_hub* hub, wired_moqtrun_req* q, wired_moqtrun_track* t) {
  moqctl_params params = {0};
  params.items[0].type = MOQCTL_PARAM_FORWARD;
  params.items[0].enc  = MOQCTL_PENC_UINT8;
  params.items[0].u8v  = 1;
  params.n             = 1;
  int sent             = moqtrun_pubupd_send(hub, q, &params);
  t->pub_paused        = (u8)!sent;
  t->resume_in         = (u8)(sent * q->upd_out);
  t->resume_retry      = (u8)!sent;
}

/* draft-22 7.6: "If at least one downstream subscriber for the Track is
 * not paused, the Relay MUST resume the upstream subscription with
 * REQUEST_UPDATE, if paused" -- FORWARD 1 on t's PUBLISH stream; draft-23
 * 7.5 unpauses it for a waiting request too. Called whenever t's PUBLISH
 * or a downstream subscription changes, or a request starts waiting. */
void moqtrun_pub_resume(wired_moqt_hub* hub, wired_moqtrun_track* t) {
  wired_moqtrun_req* q =
      moqtrun_pub_resume_due(hub, t) ? moqtrun_pub_live_req(hub, t) : 0;
  if (q) {
    moqtrun_pub_unpause(hub, q, t);
  }
}

/* draft-23 7.5: t's upstream may give an answer its Largest -- not
 * paused, and no unpause still unanswered. */
int moqtrun_track_usable(const wired_moqtrun_track* t) {
  return !t->pub_paused && !t->resume_in;
}

/* ----- the publisher's answers ----- */

/* p's stream is a PUBLISH owing answers to the hub's REQUEST_UPDATEs. */
static int moqtrun_upd_answer_ok(const wired_moqtrun_peer* p) {
  return p->req && p->req->upd_out;
}

/* 1 when type answers one of q's outstanding hub REQUEST_UPDATEs. */
int moqtrun_req_upd_answer(const wired_moqtrun_req* q, u64 type) {
  return q->upd_out &&
         (type == MOQCTL_T_REQUEST_OK || type == MOQCTL_T_REQUEST_ERROR);
}

/* REQUEST_OK: one update answered, so what waited for room goes out, an
 * unpause first. Anywhere else (the control stream) it is NOT_SUPPORTED as
 * before. */
void moqtrun_dispatch_upd_ok(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  if (!moqtrun_upd_answer_ok(p)) {
    moqtrun_dispatch_not_supported(hub, p, peer_idx, body);
    return;
  }
  wired_moqtrun_req*   q = p->req;
  wired_moqtrun_track* t = moqtrun_pubdone_track_of(p, q->request_id);
  q->upd_out--;
  moqtrun_largest_note(p, t, body);
  moqtrun_pub_answered(hub, p, MOQTRUN_REQ_ACCEPT);
  moqtrun_pub_resume(hub, t);
  moqtrun_ngr_pending(hub, t, &q->ngr);
}

/* The tick asks no more to unpause t (0: gone). */
static void moqtrun_pub_no_retry(wired_moqtrun_track* t) {
  if (t) {
    t->resume_retry = 0;
  }
}

/* REQUEST_ERROR: the update failed and the publisher ends the
 * subscription (draft-23 9.5.1, draft-18 10.9.1), so no NEW_GROUP_REQUEST
 * and no unpause is outstanding or waiting; a refused unpause fails the
 * requests waiting on it with its code (one that does not decode closed the
 * session: INTERNAL_ERROR). */
void moqtrun_dispatch_upd_err(
    wired_moqt_hub* hub, wired_moqtrun_peer* p, usz peer_idx, wired_span body) {
  moqctl_request_error e;
  if (!moqtrun_upd_answer_ok(p)) {
    moqtrun_dispatch_not_supported(hub, p, peer_idx, body);
    return;
  }
  p->req->upd_out--;
  p->req->ngr = (wired_moqtrun_ngr){0};
  moqtrun_pub_no_retry(moqtrun_pubdone_track_of(p, p->req->request_id));
  int ok = moqtrun_reqerr_take(hub, p, body, &e);
  moqtrun_pub_answered(hub, p, ok ? e.error_code : MOQCTL_ERR_INTERNAL_ERROR);
}
