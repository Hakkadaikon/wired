/* The hub's answers to a SUBSCRIBE (rtc/chatrtc_rep.c dispatches them): only
 * flags of the subscription change. */
#include "app/moqt/kvp/moqkvp.h"
#include "app/moqt/ver/moqver.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* A refused or ended subscription is tried again after this. */
#define CHATRTC_RETRY_MS 3000
/* draft-23 10.6 DYNAMIC_GROUPS. */
#define CHATRTC_PROP_DYNAMIC 0x30

static int chatrtc_prop_dyn(wired_span props, usz* off, u64* type, int* dyn) {
  moqkvp kv;
  if (moqkvp_take(props, off, type, &kv) != MOQKVP_OK) {
    return 0;
  }
  *dyn |= (kv.type == CHATRTC_PROP_DYNAMIC) & (kv.num == 1);
  return 1;
}

static int chatrtc_dynamic(wired_span props) {
  usz off  = 0;
  u64 type = 0;
  int dyn  = 0;
  while (off < props.n && chatrtc_prop_dyn(props, &off, &type, &dyn)) {
  }
  return dyn;
}

void chatrtc_rep_sub_ok(chatrtc_tgt* t, wired_span body) {
  moqctl_subscribe_ok m;
  usz                 off = 0;
  if (moqctl_subscribe_ok_take(MOQVER_D23, body, &off, &m) != MOQCTL_OK) {
    chatrtc_bad(t->s);
    return;
  }
  t->sub->alias = m.track_alias;
  t->sub->dyn   = (u8)chatrtc_dynamic(m.track_properties);
  t->sub->st    = CHATRTC_SUB_LIVE;
  t->sub->tries = 0;
}

static void chatrtc_sub_dead(chatrtc_tgt* t, u64 wait_ms) {
  t->sub->st     = CHATRTC_SUB_DEAD;
  t->sub->due_ms = t->c->now_ms + wait_ms;
  t->sub->tries++;
}

static int chatrtc_internal_error(wired_span body) {
  moqctl_request_error e;
  usz                  off = 0;
  return moqctl_request_error_take_v(MOQVER_D23, body, &off, &e) == MOQCTL_OK &&
         e.error_code == MOQCTL_ERR_INTERNAL_ERROR;
}

/* With no room for the history the hub refuses the whole SUBSCRIBE: once
 * more at once without (moqtClient.ts does the same). */
static void chatrtc_sub_refused(chatrtc_tgt* t, wired_span body) {
  int first = (t->kind == CHATRTC_CHAT) & !t->sub->nofill;
  if (first && chatrtc_internal_error(body)) {
    t->sub->nofill = 1;
    chatrtc_sub_dead(t, 0);
  } else {
    chatrtc_sub_dead(t, CHATRTC_RETRY_MS);
  }
}

/* On a live subscription this answers the REQUEST_UPDATE; PUBLISH_DONE
 * follows if that ended it. */
void chatrtc_rep_sub_refused(chatrtc_tgt* t, wired_span body) {
  if (t->sub->st == CHATRTC_SUB_LIVE) {
    t->sub->upd = 0;
  } else {
    chatrtc_sub_refused(t, body);
  }
}

void chatrtc_rep_sub_done(chatrtc_tgt* t, wired_span body) {
  (void)body;
  if (t->sub->st != CHATRTC_SUB_DEAD) {
    chatrtc_sub_dead(t, CHATRTC_RETRY_MS);
  }
}

void chatrtc_rep_sub_updated(chatrtc_tgt* t, wired_span body) {
  (void)body;
  t->sub->upd = 0;
}
