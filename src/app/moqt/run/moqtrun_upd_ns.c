#include "app/moqt/run/moqtrun_impl.h"

static int moqtrun_disc_record(wired_moqtrun_req* q, const moqctl_ns* ns);
static u64 moqtrun_upd_ns_apply(
    wired_moqt_hub* hub, wired_moqtrun_req* q, const moqctl_ns* ns);
static u64 moqtrun_upd_ns_prefix(
    wired_moqt_hub*      hub,
    wired_moqtrun_req*   q,
    const moqctl_params* params,
    const moqctl_param*  pfx);
static void moqtrun_upd_ns_forward(
    wired_moqtrun_req* q, const moqctl_params* params);
static int moqtrun_disc_auth_refused(
    const wired_moqt_hub*    hub,
    const wired_moqtrun_req* q,
    const moqctl_ns*         ns,
    const moqctl_params*     params,
    u64*                     code);
static int moqtrun_disc_refused(
    const wired_moqt_hub*    hub,
    const wired_moqtrun_req* q,
    const moqctl_ns*         ns,
    const moqctl_params*     params,
    u64*                     code);

/* Copies ns into q; 0 when it exceeds WIRED_MOQTRUN_MAX_NS (refused, never
 * truncated). */
static int moqtrun_disc_record(wired_moqtrun_req* q, const moqctl_ns* ns) {
  usz n    = 0;
  int fits = moqctl_ns_put(wired_mspan_of(q->ns, WIRED_MOQTRUN_MAX_NS), &n, ns);
  q->ns_len = n;
  return fits;
}

/* draft-ietf-moq-transport-19 10.9.1 Updating Namespace Subscriptions: a
 * SUBSCRIBE_NAMESPACE's REQUEST_UPDATE may carry a new
 * TRACK_NAMESPACE_PREFIX; the same overlap restriction as a fresh
 * SUBSCRIBE_NAMESPACE applies (moqtrun_disc_sub_check), checked against
 * the CANDIDATE prefix before it replaces the live one -- a refused
 * update -- one that does not fit included -- leaves the request's
 * existing prefix (and announcements) untouched. */
static u64 moqtrun_upd_ns_apply(
    wired_moqt_hub* hub, wired_moqtrun_req* q, const moqctl_ns* ns) {
  wired_moqtrun_req before = *q;
  u64 code = moqtrun_disc_record(q, ns) ? moqtrun_disc_clash(hub, q, q->kind)
                                        : MOQCTL_ERR_INTERNAL_ERROR;
  if (code == MOQTRUN_REQ_ACCEPT) {
    moqtrun_disc_forget(hub, q);
    return code;
  }
  q->ns_len = before.ns_len;
  bytes_memcpy(q->ns, before.ns, before.ns_len);
  return code;
}

/* The candidate prefix gets a fresh request's reserved-namespace and
 * authorization checks (moqtrun_disc_refused, with the update's own
 * token) before it may replace the live one. */
static u64 moqtrun_upd_ns_prefix(
    wired_moqt_hub*      hub,
    wired_moqtrun_req*   q,
    const moqctl_params* params,
    const moqctl_param*  pfx) {
  moqctl_ns ns;
  usz       at = 0;
  u64       code;
  if (moqctl_ns_take(pfx->bytes, &at, &ns) != MOQCTL_OK) {
    return MOQCTL_ERR_INTERNAL_ERROR;
  }
  if (moqtrun_disc_refused(hub, q, &ns, params, &code)) {
    return code;
  }
  return moqtrun_upd_ns_apply(hub, q, &ns);
}

/* A SUBSCRIBE_TRACKS update's FORWARD (draft-22 9.5; the only namespace
 * kind whose update scope admits it) is echoed on the PUBLISHes it
 * generates from now on (moqtrun_subtracks_publish_params); omitted, it
 * is unchanged. */
static void moqtrun_upd_ns_forward(
    wired_moqtrun_req* q, const moqctl_params* params) {
  const moqctl_param* f = moqctl_params_find(params, MOQCTL_PARAM_FORWARD);
  if (!f) {
    return;
  }
  q->has_forward = 1;
  q->forward     = moqtrun_param_u8(f);
}

/* A REQUEST_UPDATE of a PUBLISH_NAMESPACE or SUBSCRIBE_NAMESPACE: the
 * latter may carry TRACK_NAMESPACE_PREFIX; omitted, its prefix is
 * unchanged (10.9.1: "If omitted ... the value for the parameter is
 * unchanged"). A refusal closes the bidi stream (10.9.1), like the
 * namespace's own creation would. */
void moqtrun_update_ns(
    wired_moqt_hub*      hub,
    wired_moqtrun_peer*  p,
    wired_moqtrun_req*   q,
    const moqctl_params* params) {
  const moqctl_param* pfx =
      moqctl_params_find(params, MOQCTL_PARAM_TRACK_NAMESPACE_PREFIX);
  u64 code =
      pfx ? moqtrun_upd_ns_prefix(hub, q, params, pfx) : MOQTRUN_REQ_ACCEPT;
  if (code != MOQTRUN_REQ_ACCEPT) {
    moqtrun_send_request_error(p, code);
    moqtrun_upd_close_ns(q);
    moqtrun_upd_end(p); /* draft-23 9.5.1 */
    return;
  }
  moqtrun_upd_ns_forward(q, params);
  moqtrun_queue_request_ok(p, 0);
}

/* 10.15 / 10.18: the receiver MUST verify the request is authorized
 * (moqtrun_subscribe_refused's twin). 1 + *code when refused. */
static int moqtrun_disc_auth_refused(
    const wired_moqt_hub*    hub,
    const wired_moqtrun_req* q,
    const moqctl_ns*         ns,
    const moqctl_params*     params,
    u64*                     code) {
  const moqctl_token* t = moqtrun_auth_token_of(params);
  *code                 = MOQCTL_ERR_UNAUTHORIZED;
  if (!hub->authorize_namespace) {
    return 0;
  }
  return !moqtrun_auth_grant(
      hub, q->wt,
      hub->authorize_namespace(hub->authorize_ns_ctx, q->wt, q->kind, ns, t));
}

/* Reserved namespaces first (2.4.2/2.4.3; a prefix leading with one is
 * just as reserved), then authorization. */
static int moqtrun_disc_refused(
    const wired_moqt_hub*    hub,
    const wired_moqtrun_req* q,
    const moqctl_ns*         ns,
    const moqctl_params*     params,
    u64*                     code) {
  *code = MOQCTL_ERR_DOES_NOT_EXIST;
  if (moqtrun_ns_reserved(ns)) {
    return 1;
  }
  return moqtrun_disc_auth_refused(hub, q, ns, params, code);
}

u64 moqtrun_disc_verdict(
    const wired_moqt_hub* hub,
    wired_moqtrun_req*    q,
    const moqns_req*      m,
    moqtrun_disc_check_fn check) {
  u64 code;
  if (moqtrun_disc_refused(hub, q, &m->ns, &m->params, &code)) {
    return code;
  }
  if (!moqtrun_disc_record(q, &m->ns)) {
    return MOQCTL_ERR_INTERNAL_ERROR;
  }
  return check(hub, q);
}

/* REQUEST_OK makes the request live: the pushes follow it on the stream
 * (moqtrun_disc_sync). A refusal is answered and the stream FINed. */
void moqtrun_disc_answer(wired_moqtrun_peer* p, u64 err) {
  if (err != MOQTRUN_REQ_ACCEPT) {
    moqtrun_send_request_error(p, err);
    return;
  }
  moqtrun_queue_request_ok(p, 0);
  moqtrun_req_mark_live(p);
}
