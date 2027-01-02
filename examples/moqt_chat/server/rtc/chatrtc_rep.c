/* The hub's control messages, read inside its io ops (rtc/chatrtc.h): every
 * message becomes a flag or a small counter of the session, which the next
 * step acts on, so nothing here calls the hub and nothing can pile up. The
 * hub hands over whole messages; a cut one ends the session like any other
 * malformed one. */
#include "app/moqt/ns/moqns.h"
#include "app/moqt/ver/moqver.h"
#include "common/bytes/text/text.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* REQUEST_UPDATEs unanswered on one stream; the hub keeps 4 in flight. */
#define CHATRTC_OWED_MAX 16

void chatrtc_bad(chatrtc_sess* s) {
  chatrtc_note_close(s, 3, wired_span_cstr("protocol")); /* draft-23 12.3 */
}

/* --- own requests --- */

static void chatrtc_rep_goaway(chatrtc_tgt* t, wired_span body) {
  (void)body;
  chatrtc_fail(t->s, "going-away");
}

/* A session of this kind is all or nothing: it ends with the hub's reason. */
static void chatrtc_rep_refused(chatrtc_tgt* t, wired_span body) {
  moqctl_request_error e;
  usz                  off = 0;
  if (moqctl_request_error_take_v(MOQVER_D23, body, &off, &e) != MOQCTL_OK) {
    chatrtc_bad(t->s);
    return;
  }
  chatrtc_note_close(t->s, (u32)e.error_code, e.reason);
}

static void chatrtc_rep_pub_ok(chatrtc_tgt* t, wired_span body) {
  (void)body;
  t->s->pub[t->kind].ok = 1;
}

/* A Group not begun yet (0: any) is wanted. */
static void chatrtc_want_group(chatrtc_tgt* t, u64 group) {
  chatrtc_vup* v;
  if (!chatrtc_is_video(t->kind)) {
    return;
  }
  v = &t->s->vup[t->kind - CHATRTC_CAMERA];
  v->want |= (group == 0) | (group >= v->group);
}

static void chatrtc_updated(chatrtc_tgt* t, const moqctl_params* p) {
  const moqctl_param* g = moqctl_params_find(p, MOQCTL_PARAM_NEW_GROUP_REQUEST);
  if (g) {
    chatrtc_want_group(t, g->vi);
  }
  if (++t->s->pub[t->kind].owed > CHATRTC_OWED_MAX) {
    chatrtc_bad(t->s);
  }
}

static void chatrtc_rep_update(chatrtc_tgt* t, wired_span body) {
  moqtstat_update m;
  if (moqtstat_update_take(
          MOQVER_D23, body, MOQCTL_PCTX_UPDATE_SUBSCRIPTION, &m) == MOQCTL_OK) {
    chatrtc_updated(t, &m.params);
  } else {
    chatrtc_bad(t->s);
  }
}

/* --- dispatch --- */

typedef struct {
  u8  on;
  u64 type;
  void (*fn)(chatrtc_tgt* t, wired_span body);
} chatrtc_rep_row;

static const chatrtc_rep_row chatrtc_reps[] = {
    {CHATRTC_ON_CTL, MOQCTL_T_GOAWAY, chatrtc_rep_goaway},
    {CHATRTC_ON_PUB, MOQCTL_T_REQUEST_OK, chatrtc_rep_pub_ok},
    {CHATRTC_ON_PUB, MOQCTL_T_REQUEST_ERROR, chatrtc_rep_refused},
    {CHATRTC_ON_PUB, MOQTSTAT_T_REQUEST_UPDATE, chatrtc_rep_update},
    {CHATRTC_ON_SUB, MOQCTL_T_SUBSCRIBE_OK, chatrtc_rep_sub_ok},
    {CHATRTC_ON_SUB, MOQCTL_T_REQUEST_ERROR, chatrtc_rep_sub_refused},
    {CHATRTC_ON_SUB, MOQCTL_T_REQUEST_OK, chatrtc_rep_sub_updated},
    {CHATRTC_ON_SUB, MOQCTL_T_PUBLISH_DONE, chatrtc_rep_sub_done},
    {CHATRTC_ON_DISC, MOQNS_T_NAMESPACE, chatrtc_rep_ns},
    {CHATRTC_ON_DISC, MOQNS_T_NAMESPACE_DONE, chatrtc_rep_ns_done},
    {CHATRTC_ON_DISC, MOQCTL_T_REQUEST_ERROR, chatrtc_rep_refused},
    {CHATRTC_ON_NS, MOQCTL_T_REQUEST_ERROR, chatrtc_rep_refused},
};

static int chatrtc_row_is(const chatrtc_rep_row* r, u8 on, u64 type) {
  return (r->on == on) & (r->type == type);
}

/* Any other message needs no answer and no action here. */
static void chatrtc_rep_one(chatrtc_tgt* t, u64 type, wired_span body) {
  for (usz i = 0; i < sizeof chatrtc_reps / sizeof chatrtc_reps[0]; i++) {
    if (chatrtc_row_is(&chatrtc_reps[i], t->on, type)) {
      chatrtc_reps[i].fn(t, body);
      return;
    }
  }
}

static int chatrtc_rep_take(chatrtc_tgt* t, wired_span d, usz* off) {
  u64        type, len;
  wired_span body;
  if (moqctl_peek_header(MOQVER_D23, d, off, &type, &len) != MOQCTL_OK ||
      len > d.n - *off) {
    chatrtc_bad(t->s);
    return 0;
  }
  body = bytes_sub(d, *off, *off + (usz)len);
  *off += (usz)len;
  chatrtc_rep_one(t, type, body);
  return chatrtc_live(t->s);
}

/* The hub ended the stream: a subscription may be tried again, the session
 * cannot go on without any of the others. */
static void chatrtc_rep_fin(chatrtc_tgt* t) {
  if (t->on == CHATRTC_ON_SUB) {
    chatrtc_rep_sub_done(t, wired_span_of(0, 0));
  } else if (t->on != CHATRTC_ON_NONE) {
    chatrtc_fail(t->s, "closed");
  }
}

static void chatrtc_rep_all(chatrtc_tgt* t, wired_span d) {
  usz off = 0;
  while (off < d.n && chatrtc_rep_take(t, d, &off)) {
  }
}

/* What comes on a stream that carries nothing (any more) is dropped. */
void chatrtc_rep(chatrtc* c, chatrtc_sess* s, u64 sid, wired_span d, int fin) {
  chatrtc_tgt t = {.c = c, .s = s};
  t.on          = chatrtc_tgt_find(&t, sid);
  if (t.on != CHATRTC_ON_NONE) {
    chatrtc_rep_all(&t, d);
  }
  if (fin) {
    chatrtc_rep_fin(&t);
  }
}
