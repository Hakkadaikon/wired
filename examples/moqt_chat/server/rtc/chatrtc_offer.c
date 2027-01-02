/* One browser's join: POST /rtc?room=<22>&host=<64 hex>&id=user<k> with the
 * body "<token JSON or empty>\n<offer SDP>". The m= sections are in a fixed
 * order, a0 a1 a2 c0 c1 c2 s0 s1 s2 and the data channel; trailing ones may
 * be missing. */
#include "app/webrtc/sdp/rtcsdp.h"
#include "common/bytes/text/text.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* Offers over all clients: each costs an admission and a DTLS peer. */
#define CHATRTC_OFFER_PER_S 4
#define CHATRTC_OFFER_BURST 8
#define CHATRTC_HOST_LEN 64
/* "/?room=" room "&host=" host NUL */
#define CHATRTC_PATH_MAX (7 + CHATRTC_ROOM_LEN + 6 + CHATRTC_HOST_LEN + 1)

/* A request as far as it is understood. Lives during chatrtc_offer. */
typedef struct {
  u64          now_ms;
  wired_span   target, body;
  chatrtc_join join;
  wired_span   sdp;
  usz          mlines;
  char         path[CHATRTC_PATH_MAX];
} chatrtc_ask;

static u16 chatrtc_say(wired_obuf* out, u16 status, wired_span why) {
  out->len = 0;
  wired_obuf_put(out, why);
  return status;
}

static int chatrtc_ask_rate(chatrtc* c, chatrtc_ask* a) {
  return tokbucket_take(
      &c->offers, a->now_ms, CHATRTC_OFFER_PER_S, CHATRTC_OFFER_BURST);
}

static int chatrtc_ask_slot(chatrtc* c, chatrtc_ask* a) {
  return chatrtc_make_slot(c, a->now_ms);
}

/* Whether "key=" starts at from, in the pair that ends at to. */
static int chatrtc_is_key(wired_span t, usz from, usz to, wired_span key) {
  usz eq = from + key.n;
  return eq < to && t.p[eq] == '=' &&
         bytes_span_eq(bytes_sub(t, from, eq), key);
}

/* The value of the first pair of t's query with this key, or empty. */
static wired_span chatrtc_query(wired_span t, const char* name) {
  wired_span key = wired_span_cstr(name);
  for (usz at = bytes_find(t, 0, '?') + 1, end; at < t.n; at = end + 1) {
    end = bytes_find(t, at, '&');
    if (chatrtc_is_key(t, at, end, key)) {
      return bytes_sub(t, at + key.n + 1, end);
    }
  }
  return wired_span_of(0, 0);
}

/* "user<k>" as k, 0 for anything else. */
static u8 chatrtc_user(wired_span id) {
  int ok = id.n == 5 &&
           bytes_span_eq(wired_span_of(id.p, 4), wired_span_cstr("user"));
  return ok ? (u8)(id.p[4] - '0') : 0;
}

/* The CONNECT path a MoQT client would have used: the token signs it. */
static void chatrtc_ask_path(chatrtc_ask* a, wired_span host) {
  usz n =
      wired_cstr_append(a->path, sizeof a->path, 0, wired_span_cstr("/?room="));
  n = wired_cstr_append(a->path, sizeof a->path, n, a->join.room);
  n = wired_cstr_append(a->path, sizeof a->path, n, wired_span_cstr("&host="));
  n = wired_cstr_append(a->path, sizeof a->path, n, host);
  a->join.path = wired_span_of((const u8*)a->path, n);
}

/* The gate judges what room and host say, here only their size counts. */
static int chatrtc_ask_query(chatrtc* c, chatrtc_ask* a) {
  wired_span host = chatrtc_query(a->target, "host");
  (void)c;
  a->join.room = chatrtc_query(a->target, "room");
  a->join.id   = chatrtc_user(chatrtc_query(a->target, "id"));
  if (host.n != CHATRTC_HOST_LEN || !chatrtc_join_ok(&a->join)) {
    return 0;
  }
  chatrtc_ask_path(a, host);
  return 1;
}

/* Section i is what belongs there; the data channel ends the offer. */
static int chatrtc_line_ok(const rtcsdp_offer* o, usz i) {
  static const u8 kind[] = {RTCSDP_AUDIO, RTCSDP_AUDIO, RTCSDP_AUDIO,
                            RTCSDP_VIDEO, RTCSDP_VIDEO, RTCSDP_VIDEO,
                            RTCSDP_VIDEO, RTCSDP_VIDEO, RTCSDP_VIDEO};
  if (o->m[i].kind == RTCSDP_DATA) {
    return i + 1 == o->n;
  }
  return i < sizeof kind && o->m[i].kind == kind[i];
}

static int chatrtc_ask_lines(chatrtc_ask* a, const rtcsdp_offer* o) {
  int ok = 1;
  for (usz i = 0; i < o->n; i++) {
    ok &= chatrtc_line_ok(o, i);
    a->mlines += o->m[i].kind != RTCSDP_DATA;
  }
  return ok;
}

static int chatrtc_ask_sdp(chatrtc* c, chatrtc_ask* a) {
  rtcsdp_offer o;
  usz          nl = bytes_find(a->body, 0, '\n');
  (void)c;
  if (nl == a->body.n) {
    return 0;
  }
  a->join.token = bytes_sub(a->body, 0, nl);
  a->sdp        = bytes_sub(a->body, nl + 1, a->body.n);
  return rtcsdp_parse_offer(a->sdp, &o) && chatrtc_ask_lines(a, &o);
}

/* What is checked before the room hears of the join. The slot is last: only
 * a good offer may take one from another. */
static const struct {
  int (*ok)(chatrtc* c, chatrtc_ask* a);
  u16         status;
  const char* why;
} chatrtc_asks[] = {
    {chatrtc_ask_rate, 429, "rate-limited"},
    {chatrtc_ask_query, 400, "bad-query"},
    {chatrtc_ask_sdp, 400, "bad-offer"},
    {chatrtc_ask_slot, 503, "no-slot"}};

static u16 chatrtc_connect(
    chatrtc* c, chatrtc_sess* s, const chatrtc_ask* a, wired_obuf* out) {
  int peer = c->media.accept(c->media.ctx, a->now_ms, a->sdp, out);
  if (peer < 0) {
    chatrtc_end(c, s);
    return chatrtc_say(out, 503, wired_span_cstr("no-slot"));
  }
  chatrtc_bind(s, (usz)peer, a->mlines);
  return 200;
}

static u16 chatrtc_admit(chatrtc* c, const chatrtc_ask* a, wired_obuf* out) {
  chatrtc_sess* s = chatrtc_open(c, a->now_ms, &a->join);
  if (!chatrtc_joined(s)) {
    chatrtc_say(out, 403, wired_span_of(s->reason, s->reason_n));
    chatrtc_end(c, s);
    return 403;
  }
  return chatrtc_connect(c, s, a, out);
}

u16 chatrtc_offer(
    chatrtc*    c,
    u64         now_ms,
    wired_span  target,
    wired_span  body,
    wired_obuf* out) {
  chatrtc_ask a = {.now_ms = now_ms, .target = target, .body = body};
  for (usz i = 0; i < sizeof chatrtc_asks / sizeof chatrtc_asks[0]; i++) {
    if (!chatrtc_asks[i].ok(c, &a)) {
      return chatrtc_say(
          out, chatrtc_asks[i].status, wired_span_cstr(chatrtc_asks[i].why));
    }
  }
  out->len = 0;
  return chatrtc_admit(c, &a, out);
}
