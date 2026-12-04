/* moqt_chat's gate: participant id claims and the authorize hooks
 * (gate/chatgate.h).
 *
 * Confinement, from the frontend's wire (moqtClient.ts): PUBLISH and
 * SUBSCRIBE name tracks "<id>" / "<id>/<kind>" in wired/moqt_chat/<room>,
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

/* Only an auth room ties an id to a key; in an open room a stranger
 * must not kick a member out. */
static int chatauth_same_key(
    const chatroom* r, const chatroom_member* a, const chatroom_member* b) {
  return r->auth && chatauth_keyed(a, b) &&
         bytes_span_eq(
             wired_span_of(a->pk, CHATROOM_HOST_LEN),
             wired_span_of(b->pk, CHATROOM_HOST_LEN));
}

/* 1 when k is free for m. A holder with m's key (a crashed session that
 * still holds the id until the idle timeout) is closed "replaced" and
 * detached, which may move m within r. */
static int chatauth_free_for(
    chatroom_table* t, chatroom* r, const chatroom_member* m, u8 k) {
  chatroom_member*  h = chatauth_holder(r, k);
  wired_wt_session* hs;
  if (!h) {
    return 1;
  }
  if (!chatauth_same_key(r, h, m)) {
    return 0;
  }
  hs = h->s;
  chatroom_replace(t, hs);
  return 1;
}

/* One id per session; a second session asking a held id is
 * closed id-taken (and detached). */
static int chatauth_take_id(
    chatroom_table* t, chatroom* r, chatroom_member* m, u8 k) {
  wired_wt_session* s = m->s;
  if (m->claim) {
    return m->claim == k;
  }
  if (!chatauth_free_for(t, r, m, k)) {
    chatroom_detach(t, s);
    chatroom_refuse(t, s, CHATROOM_R_ID_TAKEN);
    return 0;
  }
  chatroom_member_of(t, s, &r)->claim = k;
  return 1;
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

static int chatauth_ns_in(const chatroom* r, const moqctl_ns* ns) {
  return chatauth_chat_ns(ns) &&
         bytes_span_eq(ns->fields[2], wired_span_of(r->id, CHATROOM_ID_LEN));
}

/* s's room when s is a member and ns lies under wired/moqt_chat/<room>. */
static chatroom* chatauth_room_of(
    chatroom_table* t, const wired_wt_session* s, const moqctl_ns* ns) {
  chatroom* r = 0;
  chatroom_member_of(t, s, &r);
  return r && chatauth_ns_in(r, ns) ? r : 0;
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
  return ns->n == 3 && chatauth_chat_ns(ns) &&
         wired_span_eq_cstr(ns->fields[2], CHATLOBBY_NS);
}

/* name is wired/moqt_chat/lobby "status", the one track a lobby session
 * may subscribe to. */
static int chatauth_lobby_track(const moqctl_ftn* name) {
  return chatauth_lobby_ns(&name->ns) &&
         wired_span_eq_cstr(name->name, CHATLOBBY_TRACK);
}

/* A member subscribes within its room, never to a track named "status". */
static int chatauth_member_sub(
    chatroom_table* t, const wired_wt_session* s, const moqctl_ftn* name) {
  return chatauth_room_of(t, s, &name->ns) &&
         !wired_span_eq_cstr(name->name, CHATLOBBY_TRACK);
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
