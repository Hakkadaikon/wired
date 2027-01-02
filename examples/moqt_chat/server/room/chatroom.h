/* moqt_chat rooms: the room table, who may enter, participant id claims,
 * the async NIP-05 verdict and the room lifecycle. The rules are described
 * in examples/moqt_chat/server.md.
 *
 * room/chatroom.c       reason tokens and codes, init, stats, key index,
 *                       shared helpers
 * room/chatroom_rules.c who may enter: join and create rules (pure)
 * room/chatroom_guest.c who may enter with no identity: guest rule (pure)
 * room/chatroom_enter.c enter, membership, detach, end
 * room/chatroom_pair.c  a key's two sessions: overlap seat, retired
 *                       member, the "replaced" close
 * room/chatroom_aside.c a member set aside while its place is judged
 * room/chatroom_life.c  tick (due ends first, then time), NIP-05
 *                       verdict, the host's end, tombstones
 *
 * The domain calls out only through chatroom_ports: sessions are closed
 * through ports.close (wired_moqt_close in the server, a recorder in the
 * tests), NIP-05 lookups are asked through ports.ask, and the room events
 * (create / live / leave / end) are reported through ports.event, so the
 * logic never needs a hub, an HTTPS client or a logger. The admission and
 * authorization around this table live in gate/chatgate.h, the NIP-05
 * client in nip05/chatnip05.h. */
#ifndef MOQT_CHAT_ROOM_H
#define MOQT_CHAT_ROOM_H

#include "app/webtransport/session/session/session.h"
#include "common/bytes/text/text.h"

/* Rooms per hub; the room build profile (moqt_room.h) sets it too. */
#ifndef WIRED_MOQT_CHAT_MAX_ROOMS
#define WIRED_MOQT_CHAT_MAX_ROOMS 3
#endif
#define CHATROOM_PEOPLE 4       /* participants per room, user1..user4 */
#define CHATROOM_ID_LEN 22      /* 16 random bytes, unpadded base64url */
#define CHATROOM_HOST_LEN 64    /* lowercase hex of the host's pubkey */
#define CHATROOM_NIP05_MAX 320  /* 64-byte local part + 253-byte domain + @ */
#define CHATROOM_VERIFY_MS 3000 /* NIP-05 lookup timeout */
/* A host 30313 dated more than this far ahead of the hub's clock is
 * ignored: a future "open" would outrank every later "ended", and a future
 * "ended" could be replayed to end a later room with the same id. Shorter
 * than CHATROOM_GONE_MS, so no "ended" this hub accepted is dated at or
 * after the creation of a room re-created once the tombstone expires. */
#define CHATROOM_HOST_SKEW_S 30
/* An ended room's id is not created again for this long: a host page that
 * lost the close auto-rejoins with its create tags and would resurrect it. */
#define CHATROOM_GONE_MS 60000
/* Tombstones kept, the oldest evicted first. Only a NIP-05-verified creator
 * (a room that reached live) leaves one, at most one live room per key and
 * per domain, so churning the ring takes that many verified creates. */
#define CHATROOM_GONE_N ((usz)2 * WIRED_MOQT_CHAT_MAX_ROOMS)

/* Session close codes (draft-ietf-moq-transport-23 13.1.1). */
#define CHATROOM_NO_ERROR 0x0
#define CHATROOM_UNAUTHORIZED 0x2
#define CHATROOM_MALFORMED_AUTH 0x16
#define CHATROOM_EXPIRED_AUTH 0x18
#define CHATROOM_INVALID_PATH 0x8       /* draft-ietf-moq-transport-22 12.2 */
#define CHATROOM_INVALID_AUTHORITY 0x19 /* draft-ietf-moq-transport-22 12.2 */

/* Close reasons (wire.md table); chatroom_reason_token names each. */
typedef enum {
  CHATROOM_R_NONE = 0, /* admitted */
  CHATROOM_R_MALFORMED,
  CHATROOM_R_EXPIRED,
  CHATROOM_R_UNAUTHORIZED,
  CHATROOM_R_NIP05,
  CHATROOM_R_ROOM_FULL,
  CHATROOM_R_ID_TAKEN,
  CHATROOM_R_NO_SLOTS,
  CHATROOM_R_NO_SUCH_ROOM,
  CHATROOM_R_ENDED,
  CHATROOM_R_BUSY,
  CHATROOM_R_REPLACED,      /* its id taken over by a new session, same key */
  CHATROOM_R_SETUP_TIMEOUT, /* no SETUP in time: empty reason */
  CHATROOM_R_INVALID_PATH,  /* a guest's path names no live, open room */
  CHATROOM_R_INVALID_AUTHORITY,
  CHATROOM_R_N
} chatroom_reason;

typedef enum {
  CHATROOM_FREE = 0,
  CHATROOM_VERIFYING,
  CHATROOM_LIVE,
  CHATROOM_ENDING
} chatroom_state;

/* Why a room ended (reported; NIP05 picks the nip05-unverified reason). */
typedef enum {
  CHATROOM_END_NONE = 0,
  CHATROOM_END_NIP05,
  CHATROOM_END_HOST,
  CHATROOM_END_LIFETIME,
  CHATROOM_END_ALONE,
  CHATROOM_END_EMPTY,
  CHATROOM_END_N
} chatroom_end_why;

/* One member: its session, the participant id it claimed (k for
 * user<k>, 0 for none, a value no id matches once retired) and its
 * token's pubkey (hex; has_pk 0 without a token), so a second session of
 * the same key can take its id over. */
typedef struct {
  wired_wt_session* s;
  u8                claim;
  u8                has_pk;
  u8                pk[CHATROOM_HOST_LEN];
} chatroom_member;

/* The claim of a member whose id moved to its key's newer session: no id
 * matches it (gate/chatauth.c). */
#define CHATROOM_RETIRED 0xFF

/* One room slot. The NIP-05 identifier is a copy (lowercased), not the
 * token: only it and the pubkey are needed after SETUP. */
typedef struct {
  /* n: seated sessions, m[0..n); dup: how many of them are the second
   * session of a key already seated (a transport switch or crash-rejoin
   * overlap), not counted as people -- see chatroom_people. */
  u8 state, auth, n, dup;
  /* The tap's verifications since the gate's last refill (gate/chatgate.c):
   * per room, and a freed slot is memset, so a slot reused before the next
   * refill starts at 0. */
  u8              taps;
  u8              id[CHATROOM_ID_LEN];
  u8              host[CHATROOM_HOST_LEN];
  u8              nip05[CHATROOM_NIP05_MAX];
  u16             nip05_len, at; /* at: index of '@' in nip05 */
  u64             nonce;         /* per room instance, never reused */
  u64             created_ms;    /* monotonic */
  u64             created_s;     /* unix seconds, for 30313 created_at */
  u64             since_ms;      /* member count last changed */
  u64             open_at;       /* newest host 30313 non-ended created_at */
  chatroom_member m[CHATROOM_PEOPLE + 1]; /* + one overlap seat */
} chatroom;

/* The member chatroom_aside holds, its room's since_ms; r 0: none. */
typedef struct {
  chatroom*       r;
  chatroom_member m;
  u64             since_ms;
} chatroom_held;

/* A room id that ended at ended_ms. */
typedef struct {
  u8  used;
  u8  id[CHATROOM_ID_LEN];
  u64 ended_ms;
} chatroom_gone;

/* Who asks to enter: the CONNECT query and the verified token's claims.
 * views: room=caller, host=caller, pubkey=caller, nip05=caller */
typedef struct {
  wired_span room;   /* ?room= */
  wired_span host;   /* ?host= */
  wired_span pubkey; /* the token signer's hex, empty without a token */
  wired_span nip05;  /* the create tag's name@domain, empty for a join */
  int        create; /* a wired-room tag names this room */
  int        auth;   /* its mode: 0 open, 1 auth, -1 other (refused) */
} chatroom_who;

/* The domain's outbound ports, one ctx (the server's chatsrv; the tests'
 * recorders). event reports create / live / leave / end (and the NIP-05
 * client's lookup result) with today's tail text; 0 = silent. */
typedef struct {
  void (*close)(void* ctx, wired_wt_session* s, u32 code, wired_span reason);
  /* A NIP-05 lookup of (nip05, pubkey) for the room in slot, nonce. */
  void (*ask)(
      void* ctx, usz slot, u64 nonce, wired_span nip05, wired_span pubkey);
  void (*event)(
      void*           ctx,
      const chatroom* r,
      usz             slot,
      const char*     what,
      const char*     tail);
  void* ctx;
} chatroom_ports;

/* The room domain state of one hub.
 * views: allow=caller */
typedef struct {
  chatroom       room[WIRED_MOQT_CHAT_MAX_ROOMS];
  chatroom_gone  gone[CHATROOM_GONE_N]; /* ring, gone_next */
  usz            gone_next;
  chatroom_held  held;
  const char*    allow; /* comma list of creator domains/keys, or 0 */
  u64            now_ms, now_s, nonce_next;
  u64            clock_ms; /* the latest tick's now, set before its ends */
  u64            lifetime_ms, alone_ms, empty_ms;
  chatroom_ports ports;
  u64            refused[CHATROOM_R_N];
} chatroom_table;

/* --- room/chatroom.c, room/chatroom_rules.c, room/chatroom_guest.c,
 * room/chatroom_enter.c, room/chatroom_pair.c --- */
void       chatroom_init(chatroom_table* t);
wired_span chatroom_reason_token(chatroom_reason r);
u32        chatroom_reason_code(chatroom_reason r);
/* Closes s with r's code and token, counted in refused[r]. */
void chatroom_refuse(chatroom_table* t, wired_wt_session* s, chatroom_reason r);
/* ASCII letter or digit. */
int chatroom_alnum(u8 c);
/* Every byte of s passes ok (1 for an empty s). */
int chatroom_all(wired_span s, int (*ok)(u8));
/* The other seated session of m's key (m keyed), 0 when none. */
chatroom_member* chatroom_twin(chatroom* r, const chatroom_member* m);
/* r's people: its seated sessions less the overlaps. */
u32 chatroom_people(const chatroom* r);
/* Rooms open (verifying or live) and their people, across every slot. */
void chatroom_stats(const chatroom_table* t, u32* open, u32* people);
/* CHATROOM_R_NONE when w may enter; *slot is its room, or
 * WIRED_MOQT_CHAT_MAX_ROOMS for a create. No side effect. */
chatroom_reason chatroom_decide(
    const chatroom_table* t, const chatroom_who* w, usz* slot);
/* A join that proves no identity. CHATROOM_R_NONE only when w->room names
 * a room whose state is CHATROOM_LIVE and whose mode byte is 0 (open),
 * w->host is its host and a seat is free; *slot is then its slot.
 * Everything else, a full room included, is CHATROOM_R_INVALID_PATH.
 * Never creates; no side effect. */
chatroom_reason chatroom_decide_guest(
    const chatroom_table* t, const chatroom_who* w, usz* slot);
/* Joins s to room slot, or creates w's room (verifying, NIP-05 asked). */
void chatroom_enter(
    chatroom_table* t, wired_wt_session* s, const chatroom_who* w, usz slot);
/* s's membership in a verifying/live room (0 when none). */
chatroom_member* chatroom_member_of(
    chatroom_table* t, const wired_wt_session* s, chatroom** room);
/* Removes s from its room, releasing its id; a no-op when not a member.
 * One of a same-key pair leaves silently: the participant stays -- unless
 * the one left is retired, which is then closed "replaced". */
void chatroom_detach(chatroom_table* t, const wired_wt_session* s);
/* Fires ports.event for room slot; silent when ports.event is 0. */
void chatroom_event(
    const chatroom_table* t, usz slot, const char* what, const char* tail);

/* --- room/chatroom_aside.c --- */
/* Until chatroom_settle, in the same call of the server, the rules see s's
 * room without s: its seat and its id are free. A no-op when s is no
 * member. */
void chatroom_aside(chatroom_table* t, const wired_wt_session* s);
/* gone: s has left for good, as with chatroom_detach. Else it is a member as
 * before; whoever was let in meanwhile must have been detached. */
void chatroom_settle(chatroom_table* t, int gone);

/* --- room/chatroom_life.c --- */
/* Ends every room due at now (before time moves on to now), then advances
 * now_ms / now_s. Pending-session expiry and the verify budgets are the
 * gate's: chatgate_tick runs the expiry right after this and refills the
 * budgets at most once per 25 ms. */
void chatroom_tick(chatroom_table* t, u64 now_ms, u64 now_s);
/* 1 while room slot is still verifying instance nonce. */
int  chatroom_awaits(const chatroom_table* t, usz slot, u64 nonce);
void chatroom_verdict(chatroom_table* t, usz slot, u64 nonce, int ok);
/* A host-signed 30313 of r: ended or not, created_at. 1 when it would
 * change r (worth verifying), see chatroom_host. */
int chatroom_host_news(
    const chatroom_table* t, const chatroom* r, int ended, u64 created_at);
void chatroom_host(chatroom_table* t, chatroom* r, int ended, u64 created_at);

#endif
