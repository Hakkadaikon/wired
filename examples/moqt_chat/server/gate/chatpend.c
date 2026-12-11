/* moqt_chat's gate: the CONNECT query, session kinds, sessions before
 * SETUP and the GOAWAY URI (gate/chatgate.h). */

#include "moqt_chat/server/gate/chatgate_impl.h"

/* ----- the CONNECT query ----- */

static wired_span chatpend_param(wired_span kv, const char* key) {
  usz eq  = bytes_find(kv, 0, '=');
  int hit = eq < kv.n && wired_span_eq_cstr(wired_span_of(kv.p, eq), key);
  return hit ? wired_span_of(kv.p + eq + 1, kv.n - eq - 1)
             : wired_span_of(0, 0);
}

static wired_span chatpend_query_in(wired_span path, const char* key) {
  usz at = bytes_find(path, 0, '?') + 1;
  while (at < path.n) {
    usz        end = bytes_find(path, at, '&');
    wired_span v   = chatpend_param(wired_span_of(path.p + at, end - at), key);
    if (v.p) {
      return v;
    }
    at = end + 1;
  }
  return wired_span_of(0, 0);
}

/* The value of key in path's query (p 0 when absent). */
wired_span chatpend_query(wired_span path, const char* key) {
  return path.p ? chatpend_query_in(path, key) : wired_span_of(0, 0);
}

static int chatpend_b64url(u8 c) {
  return chatroom_alnum(c) || c == '-' || c == '_';
}

static int chatpend_hex(u8 c) {
  return ascii_dec(c) >= 0 || (c >= 'a' && c <= 'f');
}

static int chatpend_room_id_ok(wired_span s) {
  return s.n == CHATROOM_ID_LEN && chatroom_all(s, chatpend_b64url);
}

static int chatpend_host_ok(wired_span s) {
  return s.n == CHATROOM_HOST_LEN && chatroom_all(s, chatpend_hex);
}

/* ?room=<22 base64url>&host=<64 lowercase hex>, within the copy. */
int chatpend_query_ok(wired_span path) {
  return path.n <= CHATPEND_PATH_MAX &&
         chatpend_room_id_ok(chatpend_query(path, "room")) &&
         chatpend_host_ok(chatpend_query(path, "host"));
}

/* ----- session kinds ----- */

/* A room session, WebTransport or raw QUIC, must send SETUP by then. */
#define CHATPEND_SETUP_MS 5000
#define CHATLOBBY_MS 10000 /* a lobby session is closed by then */

/* One kind: how long it may stay pending and how its timeout closes. A
 * room or raw session is refused setup-timeout (counted); a lobby session
 * gets a plain uncounted NO_ERROR close with an empty reason. */
static const struct {
  u64             timeout_ms;
  int             refuse;
  chatroom_reason reason;
} chatpend_rules[CHATPEND_KIND_N] = {
    [CHATPEND_ROOM]  = {CHATPEND_SETUP_MS, 1, CHATROOM_R_SETUP_TIMEOUT},
    [CHATPEND_LOBBY] = {CHATLOBBY_MS, 0, CHATROOM_R_NONE},
    [CHATPEND_RAW]   = {CHATPEND_SETUP_MS, 1, CHATROOM_R_SETUP_TIMEOUT}};
_Static_assert(
    sizeof chatpend_rules / sizeof chatpend_rules[0] == CHATPEND_KIND_N,
    "one rule per chatpend_kind");

/* A room path's kind, the lobby's, or CHATPEND_NONE: the lobby port
 * serves only the lobby. */
_Static_assert(CHATPEND_ROOM == 1, "chatpend_query_ok's 1 is CHATPEND_ROOM");
static chatpend_kind chatpend_path_kind(wired_span path, int lobby_port) {
  if (lobby_port) {
    return chatlobby_path(path) ? CHATPEND_LOBBY : CHATPEND_NONE;
  }
  return (chatpend_kind)chatpend_query_ok(path);
}

/* ----- pending sessions ----- */

chatpend* chatpend_of(chatgate* g, const wired_wt_session* s) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    if (g->pend[i].s == s) {
      return &g->pend[i];
    }
  }
  return 0;
}

void chatpend_drop(chatpend* p) {
  if (p) {
    bytes_memset(p, 0, sizeof *p);
  }
}

chatpend_kind chatpend_kind_of(chatgate* g, const wired_wt_session* s) {
  chatpend* p = chatpend_of(g, s);
  return p ? (chatpend_kind)p->kind : CHATPEND_NONE;
}

void chatpend_opened(
    chatgate* g, wired_wt_session* s, wired_span path, int lobby_port) {
  chatpend*     p    = chatpend_of(g, 0);
  chatpend_kind kind = chatpend_path_kind(path, lobby_port);
  if (!kind) {
    chatroom_refuse(&g->rooms, s, CHATROOM_R_NO_SUCH_ROOM);
    return;
  }
  if (!p) {
    chatroom_refuse(&g->rooms, s, CHATROOM_R_BUSY);
    return;
  }
  p->s         = s;
  p->opened_ms = g->rooms.now_ms;
  p->kind      = (u8)kind;
  g->lobby_opened += kind == CHATPEND_LOBBY;
  p->path_len = (u16)path.n;
  bytes_memcpy(p->path, path.p, path.n);
}

/* A pending session's time is up: close it as its kind's rule says. */
static void chatpend_close(chatgate* g, wired_wt_session* s, u8 kind) {
  if (!chatpend_rules[kind].refuse) {
    g->rooms.ports.close(
        g->rooms.ports.ctx, s, CHATROOM_NO_ERROR, wired_span_of(0, 0));
    return;
  }
  chatroom_refuse(&g->rooms, s, chatpend_rules[kind].reason);
}

static void chatpend_due(chatgate* g, chatpend* p, u64 now) {
  wired_wt_session* s    = p->s;
  u8                kind = p->kind;
  if (!s || now - p->opened_ms < chatpend_rules[kind].timeout_ms) {
    return;
  }
  chatpend_drop(p);
  chatpend_close(g, s, kind);
}

void chatpend_expire(chatgate* g, u64 now_ms) {
  for (usz i = 0; i < WIRED_MOQTRUN_MAX_SESSIONS; i++) {
    chatpend_due(g, &g->pend[i], now_ms);
  }
}

void chatpend_closed(chatgate* g, const wired_wt_session* s) {
  chatpend_drop(chatpend_of(g, s));
  chatroom_detach(&g->rooms, s);
}

/* ----- GOAWAY ----- */

static usz chatpend_append_room(
    const chatroom* r, const char* uri, char* out, usz cap, usz n) {
  wired_span u = wired_span_cstr(uri);
  n            = wired_cstr_append(
      out, cap, n,
      wired_span_cstr(bytes_find(u, 0, '?') < u.n ? "&room=" : "?room="));
  n = wired_cstr_append(out, cap, n, wired_span_of(r->id, CHATROOM_ID_LEN));
  n = wired_cstr_append(out, cap, n, wired_span_cstr("&host="));
  return wired_cstr_append(
      out, cap, n, wired_span_of(r->host, CHATROOM_HOST_LEN));
}

usz chatpend_goaway_uri(
    chatroom_table*         t,
    const wired_wt_session* s,
    const char*             uri,
    char*                   out,
    usz                     cap) {
  chatroom* r = 0;
  usz       n = wired_cstr_append(out, cap, 0, wired_span_cstr(uri));
  chatroom_member_of(t, s, &r);
  return r ? chatpend_append_room(r, uri, out, cap, n) : n;
}
