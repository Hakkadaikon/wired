/* moqt_chat's gate: participant id claims and the authorize hooks
 * (gate/chatgate.h).
 *
 * Confinement, from the frontend's wire (moqtClient.ts): PUBLISH and
 * SUBSCRIBE name tracks "<id>" / "<id>/<kind>" in wired/moqt_chat/<room>
 * (the WebRTC signalling to <to> is "<id>/signal/<to>", read by <to> only),
 * PUBLISH_NAMESPACE announces wired/moqt_chat/<room>/<id>[/<suffix>]. Every
 * hook first takes the room from the session's current membership of a
 * verifying or live room: a detached session grants nothing. */

#include "moqt_chat/server/gate/chatgate_impl.h"

/* ----- participant ids ----- */

static int chatauth_user_form(wired_span id) {
  return id.n == 5 && wired_span_eq_cstr(wired_span_of(id.p, 4), "user");
}

static int chatauth_user_digit(u8 d) {
  return d >= '1' && d < '1' + CHATROOM_PEOPLE;
}

/* k for "user<k>" of the room's pool, else 0. */
static u8 chatauth_id_index(wired_span id) {
  return chatauth_user_form(id) && chatauth_user_digit(id.p[4])
             ? (u8)(id.p[4] - '0')
             : 0;
}

static chatroom_member* chatauth_holder(chatroom* r, u8 k) {
  for (usz i = 0; i < r->n; i++) {
    if (r->m[i].claim == k) {
      return &r->m[i];
    }
  }
  return 0;
}

static int chatauth_keyed(const chatroom_member* a, const chatroom_member* b) {
  return a->has_pk && b->has_pk;
}

/* Both hold the same token key: the same participant, not a stranger. */
static int chatauth_same_key(
    const chatroom_member* a, const chatroom_member* b) {
  return chatauth_keyed(a, b) && bytes_span_eq(
                                     wired_span_of(a->pk, CHATROOM_HOST_LEN),
                                     wired_span_of(b->pk, CHATROOM_HOST_LEN));
}

/* 1 when k is free for m. A holder with m's key (the old session of a
 * transport switch, or a crashed one that still holds the id until the
 * idle timeout) hands the id over: it is retired and stays seated until
 * it closes, so the hub only withdraws its copy (no NAMESPACE_DONE). */
static int chatauth_free_for(chatroom* r, const chatroom_member* m, u8 k) {
  chatroom_member* h = chatauth_holder(r, k);
  if (!h) {
    return 1;
  }
  if (!chatauth_same_key(h, m)) {
    return 0;
  }
  h->claim = CHATROOM_RETIRED; /* never matched, never claims again */
  return 1;
}

/* The live id m's same-key pair holds, 0 when none. */
static u8 chatauth_pair_claim(chatroom* r, const chatroom_member* m) {
  chatroom_member* o = chatroom_twin(r, m);
  return o && o->claim != CHATROOM_RETIRED ? o->claim : 0;
}

/* An overlap may take only its pair's id: one key, one participant. */
static int chatauth_pair_blocks(chatroom* r, const chatroom_member* m, u8 k) {
  u8 p = chatauth_pair_claim(r, m);
  return p && p != k;
}

/* k is not m's: another participant holds it, or m's pair holds another
 * id (m is its overlap). */
static int chatauth_not_for(chatroom* r, chatroom_member* m, u8 k) {
  return chatauth_pair_blocks(r, m, k) || !chatauth_free_for(r, m, k);
}

/* A session asking an id not its own is closed id-taken and detached (an
 * overlap silently: its pair stays). */
static int chatauth_first_claim(
    chatroom_table* t, chatroom* r, chatroom_member* m, u8 k) {
  wired_wt_session* s = m->s;
  if (chatauth_not_for(r, m, k)) {
    chatroom_detach(t, s);
    chatroom_refuse(t, s, CHATROOM_R_ID_TAKEN);
    return 0;
  }
  m->claim = k;
  return 1;
}

/* One id per session, none again once retired. */
static int chatauth_take_id(
    chatroom_table* t, chatroom* r, chatroom_member* m, u8 k) {
  if (m->claim) {
    return m->claim == k;
  }
  return chatauth_first_claim(t, r, m, k);
}

static int chatauth_claim(
    chatroom_table* t, wired_wt_session* s, wired_span id) {
  chatroom*        r = 0;
  chatroom_member* m = chatroom_member_of(t, s, &r);
  u8               k = chatauth_id_index(id);
  if (!m || !k) {
    return 0;
  }
  return chatauth_take_id(t, r, m, k);
}

/* ----- confinement ----- */

static int chatauth_chat_ns(const moqctl_ns* ns) {
  return ns->n >= 3 && wired_span_eq_cstr(ns->fields[0], "wired") &&
         wired_span_eq_cstr(ns->fields[1], "moqt_chat");
}

/* ns is wired/moqt_chat/<room>[/...]. */
static int chatauth_ns_in(wired_span room, const moqctl_ns* ns) {
  return chatauth_chat_ns(ns) && bytes_span_eq(ns->fields[2], room);
}

/* s's room when s is a member and ns lies under wired/moqt_chat/<room>. */
static chatroom* chatauth_room_of(
    chatroom_table* t, const wired_wt_session* s, const moqctl_ns* ns) {
  chatroom* r = 0;
  chatroom_member_of(t, s, &r);
  return r && chatauth_ns_in(wired_span_of(r->id, CHATROOM_ID_LEN), ns) ? r : 0;
}

/* PUBLISH_NAMESPACE wired/moqt_chat/<room>/<id>[/...] claims <id>. */
static int chatauth_pubns(
    chatroom_table* t, wired_wt_session* s, const moqctl_ns* ns) {
  return ns->n >= 4 && chatauth_claim(t, s, ns->fields[3]);
}

int chatauth_authorize_ns(
    void*               ctx,
    wired_wt_session*   s,
    u64                 msg_type,
    const moqctl_ns*    ns,
    const moqctl_token* token) {
  chatroom_table* t = &((chatgate*)ctx)->rooms;
  (void)token;
  if (!chatauth_room_of(t, s, ns)) {
    return 0;
  }
  return msg_type == MOQNS_T_PUBLISH_NAMESPACE ? chatauth_pubns(t, s, ns) : 1;
}

/* The participant id a track name belongs to: up to its first '/'. */
static wired_span chatauth_owner(wired_span name) {
  return wired_span_of(name.p, bytes_find(name, 0, '/'));
}

int chatauth_authorize_pub(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token) {
  chatroom_table* t = &((chatgate*)ctx)->rooms;
  (void)token;
  if (name->ns.n != 3 || !chatauth_room_of(t, s, &name->ns)) {
    return 0;
  }
  return chatauth_claim(t, s, chatauth_owner(name->name));
}

static int chatauth_lobby_ns(const moqctl_ns* ns) {
  return ns->n == 3 && chatauth_ns_in(wired_span_cstr(CHATLOBBY_NS), ns);
}

/* name is wired/moqt_chat/lobby "status", the one track a lobby session
 * may subscribe to. */
static int chatauth_lobby_track(const moqctl_ftn* name) {
  return chatauth_lobby_ns(&name->ns) &&
         wired_span_eq_cstr(name->name, CHATLOBBY_TRACK);
}

/* What follows a track name's first '/', empty when there is none. */
static wired_span chatauth_past_owner(wired_span name) {
  usz at = u64_min(chatauth_owner(name).n + 1, name.n);
  return wired_span_of(name.p + at, name.n - at);
}

/* "<from>/signal/<to>" is addressed: only the member holding <to> may read
 * it (a retired claim matches no id), and an unaddressed "<from>/signal" is
 * nobody's. Any other name passes. */
static int chatauth_addressed_to(const chatroom_member* m, wired_span name) {
  wired_span kind = chatauth_past_owner(name);
  if (!wired_span_eq_cstr(chatauth_owner(kind), "signal")) {
    return 1;
  }
  return m->claim && m->claim == chatauth_id_index(chatauth_past_owner(kind));
}

/* A member subscribes within its room, never to a track named "status" nor
 * to a signal addressed to another. */
static int chatauth_member_sub(
    chatroom_table* t, const wired_wt_session* s, const moqctl_ftn* name) {
  return chatauth_room_of(t, s, &name->ns) &&
         !wired_span_eq_cstr(name->name, CHATLOBBY_TRACK) &&
         chatauth_addressed_to(chatroom_member_of(t, s, 0), name->name);
}

/* A lobby session may subscribe to the lobby track only. */
int chatauth_authorize_sub(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token) {
  chatgate* g = (chatgate*)ctx;
  (void)token;
  return chatpend_kind_of(g, s) == CHATPEND_LOBBY
             ? chatauth_lobby_track(name)
             : chatauth_member_sub(&g->rooms, s, name);
}
