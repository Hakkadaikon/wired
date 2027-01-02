/* moqt_chat's WebRTC bridge: a browser that speaks plain WebRTC joins a room
 * as an ordinary participant. Each such browser gets a virtual MoQT session:
 * the bridge is an in-process draft-23 client of the hub, so the gate's
 * rules (admission, seats, id claims, room end) hold as for any session.
 *
 * This layer names neither the hub nor the WebRTC peer layer: what it sends
 * to the hub goes through chatrtc_hub, what it sends to the browser through
 * chatrtc_media, both filled in by srv/. The wire forms are wire.md's.
 *
 * rtc/chatrtc.c        the session table, the step
 * rtc/chatrtc_offer.c  POST /rtc: the checks before the room hears of it
 * rtc/chatrtc_admit.c  the gate, who makes room, the answer
 * rtc/chatrtc_again.c  a later offer for the same browser
 * rtc/chatrtc_line.c   which m= section is whose
 * rtc/chatrtc_slot.c   room in the table, offers waiting for their browser
 * rtc/chatrtc_rate.c   how often offers are taken
 * rtc/chatrtc_ctl.c    the way to the hub: bytes, SETUP
 * rtc/chatrtc_req.c    PUBLISH, SUBSCRIBE, NAMESPACE requests, updates
 * rtc/chatrtc_rep.c    the hub's control messages, read into flags
 * rtc/chatrtc_tgt.c    which request a stream is
 * rtc/chatrtc_subrep.c those about a subscription
 * rtc/chatrtc_disc.c   those about who is in the room
 * rtc/chatrtc_mate.c   the other participants: what to subscribe and cancel
 * rtc/chatrtc_io.c     the io entry points
 * rtc/chatrtc_rx.c     the hub's data streams, in pieces as they come
 * rtc/chatrtc_rxobj.c  cut into Objects, each to its track
 * rtc/chatrtc_chunk.c  one video chunk, read and written
 * rtc/chatrtc_up.c     the browser's Opus RTP -> datagrams
 * rtc/chatrtc_vup.c    the browser's VP8 frames -> Groups of chunks
 * rtc/chatrtc_dn.c     voice Objects -> RTP
 * rtc/chatrtc_vdn.c    video chunks -> RTP
 * rtc/chatrtc_msg.c    the data channel
 * rtc/chatrtc_bw.c     how much a browser is asked to send
 *
 * Re-entrancy: the io entry points run inside hub code and never call the
 * hub; what they learn is kept in flags that chatrtc_step acts on. Only the
 * step, chatrtc_open / chatrtc_end and the browser's callbacks call the
 * hub, and none of those may run inside it. */
#ifndef MOQT_CHAT_RTC_H
#define MOQT_CHAT_RTC_H

#include "app/http3/server/srvrun/srvrun.h"
#include "app/moqt/data/moqdata.h"
#include "app/moqt/fetch/moqfetch.h"
#include "app/webrtc/rtp/rtp.h"
#include "common/bytes/util/tokbucket.h"

#define CHATRTC_PEERS 4
/* One more session and peer, for an offer that is not answered yet: with
 * CHATRTC_PEERS used, nobody makes room before it is. */
#define CHATRTC_SESSIONS (CHATRTC_PEERS + 1)
/* user1..user4 (the frontend's CANDIDATE_PARTICIPANT_IDS), and the others
 * of a room. */
#define CHATRTC_IDS 4
#define CHATRTC_MATES (CHATRTC_IDS - 1)
#define CHATRTC_ROOM_LEN 22
/* The media sections an offer can have a use for: one audio, one camera and
 * one screen per other participant. Use k is (kind - CHATRTC_AUDIO) *
 * CHATRTC_MATES + slot. */
#define CHATRTC_USES 9
/* The value that names a session in a later offer: 16 random octets, sent as
 * 32 lowercase hex digits. */
#define CHATRTC_KEY_LEN 16
/* A close reason is one of the gate's short tokens (wire.md 2.2). */
#define CHATRTC_REASON_MAX 48
/* The data channel's longest text, each way. */
#define CHATRTC_TEXT_MAX 4096
/* Longest Object passed on: a signed Nostr post of CHATRTC_TEXT_MAX bytes
 * with every byte escaped stays below it; longer ones (attachment chunks)
 * are skipped. */
#define CHATRTC_OBJ_MAX 8192
/* One hub stream's undecoded tail: an Object and its framing. */
#define CHATRTC_RX_BUF (CHATRTC_OBJ_MAX + 64)
/* Hub data streams read at once: per other participant one voice, two Groups
 * of each video track, one history and two chat streams. One more takes the
 * slot idle the longest. */
#define CHATRTC_RXS 24
/* Upstream video goes to the hub in deliveries of up to this: about 32
 * chunks, a third of the 48 KiB one WebTransport delivery may bring. */
#define CHATRTC_TX_BUF 16384

/* The tracks a participant has here. */
enum {
  CHATRTC_CHAT,
  CHATRTC_AUDIO,
  CHATRTC_CAMERA,
  CHATRTC_SCREEN,
  CHATRTC_KINDS
};

/* To the hub (srv/chatsrv_rtc.c). s is a session of this bridge.
 * open: the hub session ("moqt-23") and chatpend_opened. reset: the client's
 * RESET_STREAM, which cancels a request. closed: the session is gone.
 * aside: until settle the gate judges others as if s had left its room;
 * settle: it has (gone), or it is there as before. */
typedef struct {
  void* ctx;
  void (*open)(void* ctx, wired_wt_session* s, wired_span path);
  void (*stream)(
      void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin);
  void (*dgram)(void* ctx, wired_wt_session* s, wired_span d);
  void (*reset)(void* ctx, wired_wt_session* s, u64 sid);
  void (*closed)(void* ctx, wired_wt_session* s);
  void (*aside)(void* ctx, wired_wt_session* s);
  void (*settle)(void* ctx, int gone);
} chatrtc_hub;

/* To the browser: the wired_rtc_* calls of app/webrtc/peer/ with their
 * wired_rtc as ctx. m is the index of the section in the browser's newest
 * offer. send_* return 1 when taken; 0 (no such m-line, not
 * connected, full) loses that one packet. accept takes an offer's SDP and
 * returns the new peer, its answer appended to answer, or -1; reoffer does so
 * for a later offer of the browser behind peer: 1, or 0 and everything stays
 * as it was. wants_video: 1 when a key frame would go out on m now; 0 while
 * the path has no room for video there. send_kbps: what the path takes, all
 * sections together, 0 when not known. limit asks the browser to send at most
 * this on m, 0: as it likes. None of them
 * may call a chatrtc_on_* callback but chatrtc_on_gone. */
typedef struct {
  void* ctx;
  int (*send_rtp)(
      void* ctx, usz peer, usz m, u32 ts, int marker, wired_span payload);
  void (*skip_seq)(void* ctx, usz peer, usz m);
  void (*ask_key)(void* ctx, usz peer, usz m);
  int (*send_msg)(void* ctx, usz peer, int text, wired_span msg);
  void (*close)(void* ctx, usz peer);
  int (*accept)(void* ctx, u64 now_ms, wired_span offer, wired_obuf* answer);
  int (*reoffer)(
      void* ctx, u64 now_ms, usz peer, wired_span offer, wired_obuf* answer);
  int (*wants_video)(void* ctx, usz peer, usz m);
  u32 (*send_kbps)(void* ctx, usz peer);
  int (*limit)(void* ctx, usz peer, usz m, u32 kbps);
} chatrtc_media;

typedef struct {
  u64 epoch_ms; /* UNIX time in ms when the now_ms clock read 0 */
} chatrtc_cfg;

/* A subscription to one track of another participant. */
typedef struct {
  u64 sid, rid;
  u64 alias;  /* the fixed one until SUBSCRIBE_OK names it */
  u64 due_ms; /* FREE: no new SUBSCRIBE before this */
  u64 ask_ms; /* no new NEW_GROUP_REQUEST before this */
  u8  st;     /* CHATRTC_SUB_* */
  u8  tries;  /* refusals in a row */
  u8  nofill; /* the hub had no room for the history */
  u8  dyn;    /* the track has DYNAMIC_GROUPS 1 */
  u8  ask;    /* a key frame is wanted */
  u8  upd;    /* a REQUEST_UPDATE is unanswered */
  u8  stale;  /* withdrawn since: cancel it before anything else */
} chatrtc_sub;

/* Voice to one m-line. */
typedef struct {
  u64 ms; /* when the last frame went */
  u32 ts; /* its RTP timestamp */
  u16 seq;
  u8  have;
} chatrtc_dn;

/* Video to one m-line. */
typedef struct {
  u64 group; /* being sent, valid while have */
  u64 known; /* one past the newest Group seen, 0 before any */
  u64 ms;    /* when a chunk last went */
  u32 ts;
  u16 seq, next, count; /* frame, its next chunk, its chunks */
  u16 pid;              /* PictureID */
  u8  have;
  u8  need; /* waiting for a key frame */
} chatrtc_vdn;

/* Another participant; slot j is the j-th id without one's own. */
typedef struct {
  u8          here; /* bit per CHATRTC_* kind announced */
  u8          told; /* the browser was told of it */
  chatrtc_sub sub[CHATRTC_KINDS];
  chatrtc_dn  audio;
  chatrtc_vdn video[2];
} chatrtc_mate;

/* The browser's voice. */
typedef struct {
  u32 ssrc, ts;
  u16 rtp_seq;
  u64 next;       /* Object ID one past the newest frame */
  u8  have;       /* a packet came (ssrc, rtp_seq, ts, next) */
  u16 prev_n;     /* the newest frame, for Property 0x79; 0: none */
  u8  prev[1280]; /* an Opus frame is at most 1275 bytes (RFC 6716 3.4) */
} chatrtc_up;

/* chatrtc_vup.limit after a later offer: the peer layer still repeats the
 * one of before, so the next is said whatever it is, also 0. */
#define CHATRTC_LIMIT_UNSAID 0xffffffffu

/* One of the browser's video tracks. */
typedef struct {
  u64 sid;    /* the open Group's stream, 0: none */
  u64 group;  /* the next Group */
  u64 ns_sid; /* the announcement's request, 0: not announced */
  u64 seen_ms;
  u64 ask_ms; /* no new PLI before this */
  u64 due_ms; /* the periodic key frame is due */
  u16 seq;
  /* kbit/s the browser was asked to stay below, 0: none */
  u32 limit;
  u8  got;  /* frames came since the last key frame was asked for */
  u8  want; /* a subscriber wants a Group */
} chatrtc_vup;

/* A request of one's own PUBLISH. */
typedef struct {
  u64 sid;
  u8  ok;
  u8  owed; /* REQUEST_UPDATEs to answer */
} chatrtc_pub;

/* One data stream the hub opened. */
typedef struct {
  u64            sid;
  u64            tick; /* last use; 0: free */
  u8             kind; /* CHATRTC_RX_* */
  u64            key;  /* Track Alias, or the history's Request ID */
  u64            group;
  u64            skip; /* bytes of an overlong Object still to drop */
  moqdata_objseq seq;
  moqfetch_seq   fseq;
  usz            n;
  u8             buf[CHATRTC_RX_BUF];
} chatrtc_rx;

/* Addresses whose offers are counted at once; the one not seen for the
 * longest makes room, and the rate over all clients still holds. */
#define CHATRTC_FROMS 32
typedef struct {
  u64       key; /* chatrtc_from_key */
  tokbucket rate;
} chatrtc_from;

/* What an offer's sections are used for (rtc/chatrtc_line.c): the k-th audio
 * section for slot k's voice, the k-th video section for slot k's camera,
 * the three after those for the screens. */
typedef struct {
  u8  m[CHATRTC_USES]; /* the section of a use, 0xFF: none */
  u16 takes;           /* bit per use: the browser receives there */
} chatrtc_lines;

/* A virtual session; its address is the wired_wt_session* the hub sees. */
typedef struct {
  u8            used;
  u8            shut; /* ended, torn down by the next step */
  u8            up;   /* the browser is connected */
  u8            announced;
  u8            me; /* 0..3 for user1..user4 */
  u8            room[CHATRTC_ROOM_LEN];
  u8            key[CHATRTC_KEY_LEN]; /* names s in a later offer */
  i32           peer; /* chatrtc_media's, -1 before chatrtc_bind */
  u32           code;
  u8            reason_n;
  u8            reason[CHATRTC_REASON_MAX];
  u64           opened_ms;
  u64           from;                    /* chatrtc_join.from */
  u64           sent;                    /* bytes the hub handed over */
  u64           bidi, uni, hub_uni, rid; /* the next ids */
  u64           ctl_sid;                 /* the hub's control stream, 0: none */
  u64           ns_sid, subns_sid;       /* own announcement, discovery */
  u64           chat_group;
  u32           message_id;
  u64           rx_tick;
  chatrtc_lines line; /* of the newest offer */
  chatrtc_pub   pub[CHATRTC_KINDS];
  chatrtc_up    up_audio;
  chatrtc_vup   vup[2]; /* camera, screen */
  chatrtc_mate  mate[CHATRTC_MATES];
  chatrtc_rx    rx[CHATRTC_RXS];
} chatrtc_sess;

/* The bridge: about 1 MiB, static storage only. */
typedef struct {
  chatrtc_cfg   cfg;
  chatrtc_hub   hub;
  chatrtc_media media;
  u64           now_ms;
  u64           bw_ms;                /* chatrtc_bw_step is due */
  tokbucket     offers;               /* chatrtc_offer's rate, all clients */
  chatrtc_from  froms[CHATRTC_FROMS]; /* and of one address */
  u64           drop_opus;            /* packets that are not one 20 ms frame */
  u64           drop_msg;             /* data channel messages not taken */
  chatrtc_sess  s[CHATRTC_SESSIONS];
  u8            tx[CHATRTC_TX_BUF];
  u8            msg[CHATRTC_OBJ_MAX + 2];
} chatrtc;

/* What a join needs. from names the client for the limits per address
 * (chatrtc_from_key), 0 when not known. Views are read during chatrtc_open
 * only. views: path=caller, room=caller, token=caller */
typedef struct {
  wired_span path;  /* "/?room=..&host=..", the token's "u" ends with it */
  wired_span room;  /* CHATRTC_ROOM_LEN bytes */
  wired_span token; /* the NIP-98 event's JSON, empty for a guest */
  u8         id;    /* 1..CHATRTC_IDS for user<id> */
  u64        from;
} chatrtc_join;

/* --- rtc/chatrtc.c --- */
/* Zeroes c. */
void chatrtc_init(
    chatrtc* c, const chatrtc_cfg* cfg, chatrtc_hub hub, chatrtc_media media);
/* 1 when s is a session of this bridge: io ops on it go to chatrtc_io.c. */
int chatrtc_owns(const chatrtc* c, const wired_wt_session* s);
/* One browser's offer, a POST: its target, body and addr count. The status;
 * out = with 200 the session's value, a line feed and the SDP answer, else
 * why not: 400 bad-query, bad-offer; 403 the gate's reason token; 429
 * rate-limited; 503 no-slot. A refused one leaves no session behind. With
 * "again" in the query it is a later offer of the session its body names: 404
 * no-session when there is none, and a refused one changes nothing.
 * (rtc/chatrtc_offer.c) */
u16 chatrtc_offer(
    chatrtc* c, u64 now_ms, const wired_post_req* rq, wired_obuf* out);
/* A session that went through SETUP and admission; 0 without a free slot. A
 * refused one is shut and has the gate's code and reason. Ended by
 * chatrtc_end, or by a later step. */
chatrtc_sess* chatrtc_open(chatrtc* c, u64 now_ms, const chatrtc_join* j);
/* Its PUBLISHes, which claim the id. The hub gives the tracks of an older
 * session of that name up for good: only for one that will stay. */
void chatrtc_publish(chatrtc* c, chatrtc_sess* s);
/* Whether the hub took it all. */
int chatrtc_joined(const chatrtc_sess* s);
/* The peer chatrtc_media knows s's browser by, and its offer's sections:
 * what no section receives is not subscribed to. */
void chatrtc_bind(chatrtc_sess* s, usz peer, const chatrtc_lines* l);
/* Closes the browser and the hub session and frees s. */
void chatrtc_end(chatrtc* c, chatrtc_sess* s);
/* Once per server step, outside hub code: ends sessions, subscribes and
 * cancels, answers the hub, paces key frame requests. */
void chatrtc_step(chatrtc* c, u64 now_ms);

/* The browser's events; ctx is the chatrtc (wired_rtc_cb's shapes). An
 * unknown peer is ignored. */
void chatrtc_on_up(void* ctx, usz peer);
void chatrtc_on_gone(void* ctx, usz peer);
void chatrtc_on_rtp(void* ctx, usz peer, usz m, const rtp_hdr* h);
void chatrtc_on_frame(void* ctx, usz peer, usz m, wired_span vp8, int key);
void chatrtc_on_keyreq(void* ctx, usz peer, usz m);
void chatrtc_on_msg(void* ctx, usz peer, int text, wired_span msg);

/* --- rtc/chatrtc_io.c: the hub's io ops on an owned session. They take
 * everything at once and never call the hub. open_bidi_stream has to return
 * -1 for an owned session: the hub then serves a fill from its cache instead
 * of fetching from here. --- */
/* open_uni_stream (fin 0) / send_uni (fin 1): the new stream id, or -1 when
 * s is not open. */
i64 chatrtc_uni(chatrtc* c, wired_wt_session* s, wired_span d, int fin);
/* stream_send, stream_reply_open, stream_fin and stream_reset (both d empty,
 * fin 1): 1, or 0 when s is not open. */
int chatrtc_send(
    chatrtc* c, wired_wt_session* s, u64 sid, wired_span d, int fin);
int chatrtc_dgram(chatrtc* c, wired_wt_session* s, wired_span d);
/* close_session: recorded; the next step tears s down. */
int chatrtc_shut(chatrtc* c, wired_wt_session* s, u32 code, wired_span reason);
/* bytes_sent: grows with every send. */
u64 chatrtc_sent(const chatrtc* c, const wired_wt_session* s);

#endif
