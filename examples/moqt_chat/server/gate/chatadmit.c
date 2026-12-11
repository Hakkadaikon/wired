/* moqt_chat's gate: the NIP-98 token at SETUP (gate/chatgate.h). A token is
 * checked first (cheap checks, then BIP-340 within the per-tick cap), the room
 * rules decide, and only an admitted token is recorded in the replay cache: a
 * refused one spends nothing. The token itself is never logged or kept. */

#include "moqt_chat/server/gate/chatgate_impl.h"

#define CHATADMIT_URL_MAX 1024 /* --public-url + :path, the NIP-98 "u" */

/* ----- the token ----- */

static const chatroom_reason chatadmit_by_nip98[] = {
    [NIP98_OK]          = CHATROOM_R_NONE,
    [NIP98_MALFORMED]   = CHATROOM_R_MALFORMED,
    [NIP98_BAD_KIND]    = CHATROOM_R_UNAUTHORIZED,
    [NIP98_EXPIRED]     = CHATROOM_R_EXPIRED,
    [NIP98_BAD_U]       = CHATROOM_R_UNAUTHORIZED,
    [NIP98_BAD_METHOD]  = CHATROOM_R_UNAUTHORIZED,
    [NIP98_BAD_PAYLOAD] = CHATROOM_R_UNAUTHORIZED,
    [NIP98_BAD_ID]      = CHATROOM_R_UNAUTHORIZED,
    [NIP98_BAD_SIG]     = CHATROOM_R_UNAUTHORIZED};

static const chatroom_reason chatadmit_by_replay[] = {
    [NIP98_REPLAY_OK]   = CHATROOM_R_NONE,
    [NIP98_REPLAY_SEEN] = CHATROOM_R_UNAUTHORIZED,
    [NIP98_REPLAY_FULL] = CHATROOM_R_BUSY};

/* The id and BIP-340 check, the only step that spends the tick's budget
 * (the cheap checks of nip98_precheck run first). */
static chatroom_reason chatadmit_signed(chatgate* g) {
  if (!chatgate_spend_verify(g)) {
    return CHATROOM_R_BUSY;
  }
  return nostrev_verify(&g->ev) == NOSTREV_OK ? CHATROOM_R_NONE
                                              : CHATROOM_R_UNAUTHORIZED;
}

/* NIP-98 "u": --public-url + the CONNECT :path, byte for byte. */
static chatroom_reason chatadmit_check(
    chatgate* g, wired_span path, wired_span tok) {
  char url[CHATADMIT_URL_MAX];
  usz n = wired_cstr_append(url, sizeof url, 0, wired_span_cstr(g->public_url));
  nip98_req rq = {
      .url = wired_span_of(
          (const u8*)url, wired_cstr_append(url, sizeof url, n, path)),
      .method = wired_span_cstr("CONNECT"),
      .now    = g->rooms.now_s,
      .replay = &g->replay};
  chatroom_reason r;
  if (tok.n > CHATGATE_TOKEN_MAX) {
    return CHATROOM_R_MALFORMED;
  }
  r = chatadmit_by_nip98[nip98_precheck(
      &rq, tok, &g->ev, g->buf, sizeof g->buf)];
  return r ? r : chatadmit_signed(g);
}

/* The wired-room mode: 0 open, 1 auth, -1 anything else (refused). */
static int chatadmit_mode(wired_span m) {
  if (wired_span_eq_cstr(m, "auth")) {
    return 1;
  }
  return wired_span_eq_cstr(m, "open") ? 0 : -1;
}

/* What the verified event claims: its key, and the create tags when its
 * wired-room tag names this room. */
static void chatadmit_claims(chatgate* g, chatroom_who* w) {
  wired_span room = nostrev_tag_value(&g->ev, "wired-room", 1);
  wired_hex_encode(
      (char*)g->pubhex, sizeof g->pubhex, wired_span_of(g->ev.pubkey, 32));
  w->pubkey = wired_span_of(g->pubhex, CHATROOM_HOST_LEN);
  w->create = room.n > 0 && bytes_span_eq(room, w->room);
  w->auth   = chatadmit_mode(nostrev_tag_value(&g->ev, "wired-room", 2));
  w->nip05 =
      w->create ? nostrev_tag_value(&g->ev, "nip05", 1) : wired_span_of(0, 0);
}

static chatroom_reason chatadmit_token_who(
    chatgate* g, wired_span path, wired_span tok, chatroom_who* w) {
  chatroom_reason r = chatadmit_check(g, path, tok);
  if (r == CHATROOM_R_NONE) {
    chatadmit_claims(g, w);
  }
  return r;
}

/* Records the admitted token's id (never before authorisation). */
static chatroom_reason chatadmit_spend(chatgate* g, int has_token) {
  return has_token
             ? chatadmit_by_replay[nip98_replay_admit(
                   &g->replay, g->ev.id, g->ev.created_at, g->rooms.now_s)]
             : CHATROOM_R_NONE;
}

static chatroom_reason chatadmit_who(
    chatgate* g, wired_wt_session* s, const chatroom_who* w, int has_token) {
  usz             slot = 0;
  chatroom_reason r    = chatroom_decide(&g->rooms, w, &slot);
  if (r == CHATROOM_R_NONE) {
    r = chatadmit_spend(g, has_token);
  }
  if (r == CHATROOM_R_NONE) {
    chatroom_enter(&g->rooms, s, w, slot);
  }
  return r;
}

static chatroom_reason chatadmit_path(
    chatgate*           g,
    wired_wt_session*   s,
    const chatpend*     p,
    const moqctl_token* token) {
  wired_span   path = wired_span_of(p->path, p->path_len);
  chatroom_who w    = {
      .room = chatpend_query(path, "room"),
      .host = chatpend_query(path, "host")};
  chatroom_reason r =
      token ? chatadmit_token_who(g, path, token->value, &w) : CHATROOM_R_NONE;
  return r ? r : chatadmit_who(g, s, &w, token != 0);
}

u32 chatadmit_finish(
    chatgate* g, wired_wt_session* s, chatroom_reason r, wired_span* reason) {
  chatpend_drop(chatpend_of(g, s));
  g->rooms.refused[r]++;
  *reason = chatroom_reason_token(r);
  if (r != CHATROOM_R_NONE) {
    /* room-ended's code is NO_ERROR, which alone would admit: close here. */
    g->rooms.ports.close(
        g->rooms.ports.ctx, s, chatroom_reason_code(r), *reason);
  }
  return chatroom_reason_code(r);
}

/* A session with no pending record lands here too: unauthorized. */
static u32 chatadmit_room(
    chatgate*                   g,
    wired_wt_session*           s,
    const wired_moqt_admit_req* rq,
    wired_span*                 reason) {
  chatpend*       p = chatpend_of(g, s);
  chatroom_reason r =
      p ? chatadmit_path(g, s, p, rq->token) : CHATROOM_R_UNAUTHORIZED;
  return chatadmit_finish(g, s, r, reason);
}

/* A lobby session is admitted without a token and stays pending, so it
 * still closes at CHATLOBBY_MS; it is not counted as admitted. */
static u32 chatadmit_lobby(
    chatgate*                   g,
    wired_wt_session*           s,
    const wired_moqt_admit_req* rq,
    wired_span*                 reason) {
  (void)g;
  (void)s;
  (void)rq;
  (void)reason;
  return 0;
}

/* The handler is picked by how the session opened (its pending kind),
 * never by what its SETUP carries. */
static u32 (*const chatadmit_by_kind[])(
    chatgate*, wired_wt_session*, const wired_moqt_admit_req*, wired_span*) = {
    [CHATPEND_NONE]  = chatadmit_room,
    [CHATPEND_ROOM]  = chatadmit_room,
    [CHATPEND_LOBBY] = chatadmit_lobby,
    [CHATPEND_RAW]   = chatadmit_raw};
_Static_assert(
    sizeof chatadmit_by_kind / sizeof chatadmit_by_kind[0] == CHATPEND_KIND_N,
    "one handler per chatpend_kind");

u32 chatadmit_session(
    void*                       ctx,
    wired_wt_session*           s,
    const wired_moqt_admit_req* rq,
    wired_span*                 reason) {
  chatgate* g = (chatgate*)ctx;
  return chatadmit_by_kind[chatpend_kind_of(g, s)](g, s, rq, reason);
}
