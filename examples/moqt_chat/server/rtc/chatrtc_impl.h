/* Shared inside rtc/ only (rtc/chatrtc.h). */
#ifndef MOQT_CHAT_RTC_IMPL_H
#define MOQT_CHAT_RTC_IMPL_H

#include "app/moqt/tstat/moqtstat.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "moqt_chat/server/rtc/chatrtc.h"

/* chatrtc_sub.st */
enum { CHATRTC_SUB_FREE, CHATRTC_SUB_SENT, CHATRTC_SUB_LIVE, CHATRTC_SUB_DEAD };
/* chatrtc_rx.kind */
enum { CHATRTC_RX_NEW, CHATRTC_RX_SUBG, CHATRTC_RX_FETCH, CHATRTC_RX_DEAD };

/* What a stream of the hub's or a request carries. */
enum {
  CHATRTC_ON_NONE,
  CHATRTC_ON_CTL,  /* the hub's control stream */
  CHATRTC_ON_PUB,  /* a PUBLISH */
  CHATRTC_ON_SUB,  /* a SUBSCRIBE */
  CHATRTC_ON_DISC, /* SUBSCRIBE_NAMESPACE */
  CHATRTC_ON_NS    /* a PUBLISH_NAMESPACE */
};

/* Every control message but SETUP: three namespace fields, a name,
 * parameters. */
#define CHATRTC_CTL_MAX 192
#define CHATRTC_HOST_LEN 64
/* "/?room=" room "&host=" host NUL */
#define CHATRTC_PATH_MAX (7 + CHATRTC_ROOM_LEN + 6 + CHATRTC_HOST_LEN + 1)
/* A video frame is cut into this many bytes (the frontend's
 * MAX_CHUNK_BYTES); a chunk's Object has an ID delta, a length, at most 19
 * bytes of header and those. */
#define CHATRTC_CHUNK 480
#define CHATRTC_CHUNK_OBJ (1 + 2 + 19 + CHATRTC_CHUNK)
/* Most chunk data taken from others: it goes out in one RTP packet. */
#define CHATRTC_VDN_MAX 1100

/* One track kind: its name's suffix, the Track Alias of user1's (each next
 * id is one higher) and the Publisher Priority of its streams. */
typedef struct {
  const char* suffix;
  u8          alias;
  u8          prio;
} chatrtc_track;
extern const chatrtc_track chatrtc_tracks[CHATRTC_KINDS];

/* An Object of another participant, whichever way it came. */
typedef struct {
  u64        group;
  wired_span props;
  wired_span payload;
} chatrtc_obj;

/* Where a control message arrived. */
typedef struct {
  chatrtc*      c;
  chatrtc_sess* s;
  u8            on;   /* CHATRTC_ON_* */
  u8            kind; /* ON_PUB, ON_SUB */
  chatrtc_sub*  sub;  /* ON_SUB */
} chatrtc_tgt;

/* One of the browser's frames, to be cut into chunks. */
typedef struct {
  wired_span data;
  u16        seq, count;
  u8         key;
} chatrtc_frame;

/* Another participant's chunk. */
typedef struct {
  u16        seq, idx, count;
  u8         start; /* first chunk of a key frame */
  wired_span data;
} chatrtc_chunk;

static inline int chatrtc_is_video(usz kind) { return kind >= CHATRTC_CAMERA; }

/* What slot 0's section of a kind is used for; slot j's is j further. */
static inline usz chatrtc_use(usz kind) {
  return (kind - CHATRTC_AUDIO) * CHATRTC_MATES;
}

/* The id index of mate slot j: the ids without s's own, in order. */
static inline u8 chatrtc_mate_id(const chatrtc_sess* s, usz j) {
  return (u8)(j + (j >= s->me));
}

static inline wired_wt_session* chatrtc_wt(chatrtc_sess* s) {
  return (wired_wt_session*)s;
}

static inline int chatrtc_live(const chatrtc_sess* s) {
  return s->used && !s->shut;
}

/* The section slot j's track of this kind goes to; 0xFF, which no offer has,
 * without one. */
static inline usz chatrtc_line_of(const chatrtc_sess* s, usz kind, usz j) {
  return s->line.m[chatrtc_use(kind) + j];
}

/* chatrtc_line.c */
/* The sections of an offer: 0 when it is no SDP offer, or has sections
 * without a use. */
int chatrtc_lines_read(wired_span sdp, chatrtc_lines* out);
/* What section m is used for, CHATRTC_USES when for nothing. */
usz chatrtc_line_use(const chatrtc_lines* l, usz m);
/* s's browser made a new offer: tracks whose section changed are cancelled,
 * and the next steps subscribe anew. */
void chatrtc_lines_set(chatrtc_sess* s, const chatrtc_lines* l);

/* A request as far as it is understood. Lives during chatrtc_offer.
 * views: target=caller, body=caller, sdp=caller */
typedef struct {
  u64           now_ms;
  wired_span    target, body;
  chatrtc_join  join;
  wired_span    sdp;
  chatrtc_lines line;
  chatrtc_sess* sess; /* again: whose offer it is; else who goes for it */
  char          path[CHATRTC_PATH_MAX];
} chatrtc_ask;

/* One thing to check, and what the refusal says. */
typedef struct {
  int (*ok)(chatrtc* c, chatrtc_ask* a);
  u16         status;
  const char* why;
} chatrtc_check;

/* chatrtc_offer.c */
/* out = why; returns status. */
u16 chatrtc_say(wired_obuf* out, u16 status, wired_span why);
/* Checks in order: 200, or the first refusal with its reason in out. */
u16 chatrtc_checked(
    chatrtc* c, chatrtc_ask* a, const chatrtc_check* k, usz n, wired_obuf* out);
int chatrtc_ask_rate(chatrtc* c, chatrtc_ask* a);
/* Cuts the body into its first line, returned, and the offer: a->sdp and
 * a->line; 0 when it is not one. */
int chatrtc_ask_body(chatrtc_ask* a, wired_span* line);
/* out = s's value as the line in front of the answer. */
void chatrtc_key_line(const chatrtc_sess* s, wired_obuf* out);

/* chatrtc_admit.c: the rest of a checked first offer; a->sess = who goes for
 * it, or 0. */
u16 chatrtc_admit(chatrtc* c, const chatrtc_ask* a, wired_obuf* out);

/* chatrtc_again.c: a later offer, whole. */
u16 chatrtc_again(chatrtc* c, chatrtc_ask* a, wired_obuf* out);

/* chatrtc.c */
/* Marks s ended; the next step tears it down. */
void chatrtc_note_close(chatrtc_sess* s, u32 code, wired_span why);
/* 1 when j names an id and a room of the right size. */
int chatrtc_join_ok(const chatrtc_join* j);
/* An unused slot, or 0. */
chatrtc_sess* chatrtc_free_slot(chatrtc* c);
/* 1 when there is room for an offer of from; *out = the session to end for
 * it once it is answered, or 0. With CHATRTC_PEERS used, that is the one
 * that waited for its browser the longest, if that is 2 s: POSTs nobody
 * stands behind do not keep others out. Half of them at most wait for
 * browsers of one address: an offer beyond that only replaces its own. */
int chatrtc_room_for(chatrtc* c, u64 now_ms, u64 from, chatrtc_sess** out);

/* --- rtc/chatrtc_rate.c --- */
/* Names the client of addr (wired_post_req.addr): its IPv4 address, or the
 * /64 its IPv6 address is in, which one client can have all of. */
u64 chatrtc_from_key(const u8* addr);
/* Takes an offer of from, or 0: over the rate of its address or of all. */
int chatrtc_rate_take(chatrtc* c, u64 now_ms, u64 from);
/* The open, not shut session the browser peer belongs to, or 0. */
chatrtc_sess* chatrtc_by_peer(chatrtc* c, usz peer);
void          chatrtc_fail(chatrtc_sess* s, const char* why);

/* chatrtc_ctl.c: o, or Type, Length and body, to the hub on stream sid,
 * unless s ended. */
void chatrtc_to_hub(chatrtc* c, chatrtc_sess* s, u64 sid, wired_obuf* o);
/* Appends the SUBGROUP_HEADER of one of s's own tracks, on the stream its
 * Group gets. */
void chatrtc_group_hdr(
    const chatrtc_sess* s, usz kind, u64 group, wired_obuf* o);
/* Cancels the request on sid. */
void chatrtc_hub_reset(chatrtc* c, chatrtc_sess* s, u64 sid);
/* The next Request ID, a client uni stream's id. */
u64  chatrtc_rid_next(chatrtc_sess* s);
u64  chatrtc_uni_next(chatrtc_sess* s);
void chatrtc_ctl_send(
    chatrtc* c, chatrtc_sess* s, u64 sid, u64 type, wired_span body);
void chatrtc_ctl_setup(chatrtc* c, chatrtc_sess* s, wired_span token);
void chatrtc_ctl_ok(chatrtc* c, chatrtc_sess* s, u64 sid);

/* chatrtc_req.c: one request each, on a stream of its own. */
void chatrtc_ctl_publish(chatrtc* c, chatrtc_sess* s, usz kind);
/* Announces <own id>[/<kind>]; stores the stream id before sending. */
void chatrtc_ctl_announce(chatrtc* c, chatrtc_sess* s, usz kind, u64* sid);
void chatrtc_ctl_discover(chatrtc* c, chatrtc_sess* s);
void chatrtc_ctl_subscribe(chatrtc* c, chatrtc_sess* s, usz j, usz kind);
void chatrtc_ctl_new_group(
    chatrtc* c, chatrtc_sess* s, chatrtc_sub* b, u64 group);

/* chatrtc_rep.c: whole control messages on stream sid, flags only. */
void chatrtc_rep(chatrtc* c, chatrtc_sess* s, u64 sid, wired_span d, int fin);

/* chatrtc_tgt.c: what sid carries (t->on), and its kind and sub in t. */
u8 chatrtc_tgt_find(chatrtc_tgt* t, u64 sid);

/* Ends s for a malformed message. */
void chatrtc_bad(chatrtc_sess* s);

/* chatrtc_subrep.c, chatrtc_disc.c: one message's body each. */
void chatrtc_rep_sub_ok(chatrtc_tgt* t, wired_span body);
void chatrtc_rep_sub_refused(chatrtc_tgt* t, wired_span body);
void chatrtc_rep_sub_done(chatrtc_tgt* t, wired_span body);
void chatrtc_rep_sub_updated(chatrtc_tgt* t, wired_span body);
void chatrtc_rep_ns(chatrtc_tgt* t, wired_span body);
void chatrtc_rep_ns_done(chatrtc_tgt* t, wired_span body);

/* chatrtc_mate.c */
void chatrtc_mates_step(chatrtc* c, chatrtc_sess* s);

/* chatrtc_rx.c: a data stream the hub opened, its bytes, its end; each whole
 * Object goes to its track's function below, as does a datagram's. */
void chatrtc_rx_begin(chatrtc_sess* s, u64 sid);
void chatrtc_rx_data(chatrtc* c, chatrtc_sess* s, u64 sid, wired_span d);
void chatrtc_rx_end(chatrtc_sess* s, u64 sid);
/* chatrtc_rxobj.c: a datagram; the next item of stream r in its bytes b. */
void chatrtc_rx_dgram(chatrtc* c, chatrtc_sess* s, wired_span d);
int  chatrtc_rx_next(
    chatrtc* c, chatrtc_sess* s, chatrtc_rx* r, wired_span b, usz* off);

/* chatrtc_bw.c: 1 when a participant could show a key frame of s's video track
 * now: somebody of another transport, or a browser that watches it and whose
 * path has room. */
int chatrtc_bw_used(const chatrtc* c, const chatrtc_sess* s, usz kind);
/* Once per step. */
void chatrtc_bw_step(chatrtc* c);

/* chatrtc_chunk.c: chunk idx of f appended to o as an Object; the chunk in
 * p, 0 when malformed; a VP8 key frame's size (RFC 6386 9.1, at least 10
 * bytes). */
void chatrtc_chunk_put(const chatrtc_frame* f, usz idx, wired_obuf* o);
int  chatrtc_chunk_take(wired_span p, chatrtc_chunk* k);
usz  chatrtc_vp8_width(wired_span f);
usz  chatrtc_vp8_height(wired_span f);

/* chatrtc_up.c, chatrtc_vup.c */
void chatrtc_vup_open(chatrtc* c, chatrtc_sess* s);
void chatrtc_vup_step(chatrtc* c, chatrtc_sess* s);

/* chatrtc_dn.c, chatrtc_vdn.c, chatrtc_msg.c: one Object of mate j. */
void chatrtc_dn_obj(
    chatrtc* c, chatrtc_sess* s, usz j, usz kind, const chatrtc_obj* o);
void chatrtc_vdn_obj(
    chatrtc* c, chatrtc_sess* s, usz j, usz kind, const chatrtc_obj* o);
void chatrtc_msg_obj(
    chatrtc* c, chatrtc_sess* s, usz j, usz kind, const chatrtc_obj* o);
/* Tells the browser mate j joined (on) or left; 1 when taken. */
int chatrtc_msg_presence(chatrtc* c, chatrtc_sess* s, usz j, int on);

#endif
