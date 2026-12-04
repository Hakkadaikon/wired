/* moqt_chat's NIP-05 client (nip05/chatnip05.c): outbound HTTPS lookups
 * for the room domain. It implements the room's ask port and reaches the
 * rooms only through chatroom_awaits / chatroom_verdict / chatroom_event
 * (room/chatroom.h); the --nip05-* flags are cli's (cli/chatcfg.h). */
#ifndef MOQT_CHAT_NIP05_H
#define MOQT_CHAT_NIP05_H

#include "app/https/client/https.h"
#include "moqt_chat/server/room/chatroom.h"

/* The whole lookup (DNS, TCP, TLS, HTTP), under CHATROOM_VERIFY_MS so a
 * slow host ends as a failed lookup, not as the room's own timeout. */
#define CHATROOM_NIP05_TIMEOUT_MS 2500
/* nostr.json body cap, 64 KiB; a larger body fails the lookup. */
#define CHATROOM_NIP05_BODY (64u * 1024u)
/* "https://" + domain + "/.well-known/nostr.json?name=" + local + NUL. */
#define CHATROOM_NIP05_URL (8 + 29 + CHATROOM_NIP05_MAX + 1)

/* One room slot's lookup: queued by the ask, started and stepped by the
 * poll; zeroed is idle. */
typedef struct {
  u8              queued;
  u16             url_n, local_n; /* the local part ends url */
  u64             nonce;
  u8              host[CHATROOM_HOST_LEN];
  char            url[CHATROOM_NIP05_URL];
  u8              body[CHATROOM_NIP05_BODY];
  wired_https_req req;
} chatroom_lookup;

/* The NIP-05 client: one HTTPS GET per verifying room, about 210 KiB per
 * room, so static storage only. opt.body is set per request. */
typedef struct {
  wired_https_opt opt;
  u8              json[CHATROOM_NIP05_BODY]; /* nip05json's decode buffer */
  chatroom_lookup ask[WIRED_MOQT_CHAT_MAX_ROOMS];
} chatroom_nip05;

/* The room's ask port shape (ctx = the client): queues the lookup of
 * slot. The server wraps it so the ports' one ctx stays the chatsrv. */
void chatroom_nip05_ask(
    void* ctx, usz slot, u64 nonce, wired_span nip05, wired_span pubkey);
/* Starts queued lookups, steps running ones without blocking and hands
 * each result to chatroom_verdict: only a 200 whose names[local] is the
 * room's host key verifies. A lookup whose room stopped verifying (ended,
 * timed out, slot reused) is aborted. From on_step. */
void chatroom_nip05_poll(chatroom_nip05* c, chatroom_table* t, u64 now_ms);

#endif
