/* moqt_chat rooms: the NIP-05 lookups (room/chatroom.h). Each verifying room
 * gets one GET of https://<domain>/.well-known/nostr.json?name=<local> through
 * the SDK's HTTPS client (wired_https_*), stepped from on_step; only a 200
 * whose names[local] equals the room's host key verifies (NIP-05). The
 * room's copy of the identifier is already lowercased and limited to
 * [a-z0-9._-] @ [a-z0-9.-] (room/chatroom_rules.c), so it is safe in the URL;
 * the host is checked again by the client's SSRF policy. */

#include "app/nostr/nip05/nip05json.h"
#include "common/fmt/fmt.h"
#include "moqt_chat/server/room/chatroom.h"

static usz chatroom_nip05_url(char* url, wired_span nip05, usz at) {
  wired_span domain = wired_span_of(nip05.p + at + 1, nip05.n - at - 1);
  usz        n      = wired_cstr_append(
      url, CHATROOM_NIP05_URL, 0, wired_span_cstr("https://"));
  n = wired_cstr_append(url, CHATROOM_NIP05_URL, n, domain);
  n = wired_cstr_append(
      url, CHATROOM_NIP05_URL, n,
      wired_span_cstr("/.well-known/nostr.json?name="));
  return wired_cstr_append(
      url, CHATROOM_NIP05_URL, n, wired_span_of(nip05.p, at));
}

void chatroom_nip05_ask(
    void* ctx, usz slot, u64 nonce, wired_span nip05, wired_span pubkey) {
  chatroom_lookup* a  = &((chatroom_nip05*)ctx)->ask[slot];
  usz              at = bytes_find(nip05, 0, '@');
  a->nonce            = nonce;
  a->local_n          = (u16)at;
  a->url_n            = (u16)chatroom_nip05_url(a->url, nip05, at);
  bytes_memcpy(a->host, pubkey.p, CHATROOM_HOST_LEN);
  a->queued = 1;
}

static int chatroom_nip05_got(const chatroom_lookup* a) {
  return a->req.res == WIRED_HTTPS_DONE && a->req.status == 200;
}

/* wired_https_err as a log word, by value. */
static const char* const chatroom_nip05_errs[] = {
    "none",   "dns",  "connect",   "tls",     "cert",
    "policy", "http", "too-large", "timeout", "status"};
_Static_assert(
    sizeof chatroom_nip05_errs / sizeof chatroom_nip05_errs[0] ==
        WIRED_HTTPS_E_STATUS + 1,
    "one word per wired_https_err");

/* The verdict, rank + 1 indexing it: no 200 response, malformed JSON, no
 * such name, another key, the room's host key. */
static const char* const chatroom_nip05_whys[] = {
    "fetch", "bad-json", "no-name", "mismatch", "ok"};

/* -1 without a 200 response, else nip05json_lookup's -1 / 0 / 1 plus 1,
 * and 3 when the name's value is the host key. */
static int chatroom_nip05_rank(chatroom_nip05* c, const chatroom_lookup* a) {
  wired_span v = {0, 0};
  wired_span local =
      wired_span_of((const u8*)a->url + a->url_n - a->local_n, a->local_n);
  int r;
  if (!chatroom_nip05_got(a)) {
    return -1;
  }
  r = nip05json_lookup(a->req.body, local, c->json, sizeof c->json, &v);
  return r + 1 +
         (r == 1 &&
          bytes_span_eq(v, wired_span_of(a->host, CHATROOM_HOST_LEN)));
}

static void chatroom_nip05_done(chatroom_nip05* c, chatroom_table* t, usz i) {
  chatroom_lookup* a    = &c->ask[i];
  int              rank = chatroom_nip05_rank(c, a);
  char             tail[64];
  wired_snprintf(
      tail, sizeof tail, "ok=%d why=%s err=%s status=%u", rank == 3,
      chatroom_nip05_whys[rank + 1], chatroom_nip05_errs[a->req.err],
      (u32)a->req.status);
  chatroom_log(t, &t->room[i], "nip05", tail);
  chatroom_verdict(t, i, a->nonce, rank == 3);
}

static void chatroom_nip05_run(
    chatroom_nip05* c, chatroom_table* t, usz i, u64 now_ms) {
  chatroom_lookup* a = &c->ask[i];
  if (a->queued) {
    c->opt.body = wired_mspan_of(a->body, sizeof a->body);
    a->queued   = 0;
    (void)wired_https_get(
        &a->req, &c->opt, wired_span_of((const u8*)a->url, a->url_n),
        now_ms); /* a refused URL ends at once: the step reports it */
  }
  if (wired_https_step(&a->req, now_ms) != WIRED_HTTPS_PENDING) {
    chatroom_nip05_done(c, t, i);
  }
}

void chatroom_nip05_poll(chatroom_nip05* c, chatroom_table* t, u64 now_ms) {
  for (usz i = 0; i < WIRED_MOQT_CHAT_MAX_ROOMS; i++) {
    if (chatroom_awaits(t, i, c->ask[i].nonce)) {
      chatroom_nip05_run(c, t, i, now_ms);
    } else {
      wired_https_abort(&c->ask[i].req);
    }
  }
}
