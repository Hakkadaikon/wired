/* moqt_chat's gate: the Object tap that sees the host's 30313
 * (gate/chatgate.h). Only sessions that joined with the room host's key
 * are read. Its BIP-340 budget is per room and 25 ms (CHATTAP_VERIFY_CAP),
 * apart from other rooms' and admission's. */

#include "moqt_chat/server/gate/chatgate.h"

#define CHATTAP_MEETING_KIND 30313
/* BIP-340 verifications of tapped 30313s per room between two refills
 * (chatgate_tick): the host's "live" update and its "ended" both fit. */
#define CHATTAP_VERIFY_CAP 2

/* m (0 for a session in no room) joined r with the host's key. */
static int chattap_host_seat(const chatroom_member* m, const chatroom* r) {
  return m && m->has_pk &&
         bytes_span_eq(
             wired_span_of(m->pk, CHATROOM_HOST_LEN),
             wired_span_of(r->host, CHATROOM_HOST_LEN));
}

static int chattap_meeting_track(wired_span name) {
  static const char sfx[] = "/nostr-30313";
  usz               n     = sizeof sfx - 1;
  return name.n >= n &&
         wired_span_eq_cstr(wired_span_of(name.p + name.n - n, n), sfx);
}

/* ev is signed by r's host and names r's space: a = 30312:<host>:<id>. */
static int chattap_from_host(chatgate* g, const chatroom* r) {
  char a[6 + CHATROOM_HOST_LEN + 1 + CHATROOM_ID_LEN + 1];
  usz  n = wired_cstr_append(a, sizeof a, 0, wired_span_cstr("30312:"));
  n      = wired_cstr_append(
      a, sizeof a, n, wired_span_of(r->host, CHATROOM_HOST_LEN));
  n = wired_cstr_append(a, sizeof a, n, wired_span_cstr(":"));
  n = wired_cstr_append(a, sizeof a, n, wired_span_of(r->id, CHATROOM_ID_LEN));
  wired_hex_encode(
      (char*)g->pubhex, sizeof g->pubhex, wired_span_of(g->ev.pubkey, 32));
  return bytes_span_eq(
             wired_span_of(g->pubhex, CHATROOM_HOST_LEN),
             wired_span_of(r->host, CHATROOM_HOST_LEN)) &&
         bytes_span_eq(
             nostrev_tag_value(&g->ev, "a", 1), wired_span_of((const u8*)a, n));
}

/* payload is a 30313 of r's host (status read into *ended). */
static int chattap_meeting_of(
    chatgate* g, const chatroom* r, wired_span payload, int* ended) {
  if (!nostrev_parse(&g->ev, payload.p, payload.n, g->buf, sizeof g->buf)) {
    return 0;
  }
  *ended = wired_span_eq_cstr(nostrev_tag_value(&g->ev, "status", 1), "ended");
  return g->ev.kind == CHATTAP_MEETING_KIND && chattap_from_host(g, r);
}

static int chattap_meeting_due(
    chatgate* g, const chatroom* r, wired_span payload, int* ended) {
  return chattap_meeting_of(g, r, payload, ended) &&
         chatroom_host_news(&g->rooms, r, *ended, g->ev.created_at);
}

static int chattap_budget(chatroom* r) {
  if (r->taps >= CHATTAP_VERIFY_CAP) {
    return 0;
  }
  r->taps++;
  return 1;
}

static int chattap_verified(chatgate* g, chatroom* r) {
  return chattap_budget(r) && nostrev_verify(&g->ev) == NOSTREV_OK;
}

/* The signature is checked last, only when the event would change r. */
static int chattap_meeting_news(
    chatgate* g, chatroom* r, wired_span payload, int* ended) {
  return chattap_meeting_due(g, r, payload, ended) && chattap_verified(g, r);
}

static int chattap_tapped(
    chatgate* g, chatroom* r, wired_span name, wired_span payload, int* ended) {
  return chattap_meeting_track(name) &&
         chattap_meeting_news(g, r, payload, ended);
}

/* wired_moqt_tap_fn: the room is the publisher's, not the namespace's. */
void chattap_tap(
    void*             ctx,
    wired_wt_session* s,
    wired_span        ns,
    wired_span        name,
    wired_span        payload) {
  chatgate*        g     = (chatgate*)ctx;
  chatroom*        r     = 0;
  int              ended = 0;
  chatroom_member* m     = chatroom_member_of(&g->rooms, s, &r);
  (void)ns;
  if (chattap_host_seat(m, r) && chattap_tapped(g, r, name, payload, &ended)) {
    chatroom_host(&g->rooms, r, ended, g->ev.created_at);
  }
}
