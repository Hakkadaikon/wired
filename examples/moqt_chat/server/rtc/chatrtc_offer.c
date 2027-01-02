/* One browser's join: POST /rtc?room=<22>&host=<64 hex>&id=user<k> with the
 * body "<token JSON or empty>\n<offer SDP>"; and what it has in common with
 * a later offer (rtc/chatrtc_again.c). */
#include "common/bytes/text/text.h"
#include "common/platform/rng/rng.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

u16 chatrtc_say(wired_obuf* out, u16 status, wired_span why) {
  out->len = 0;
  wired_obuf_put(out, why);
  return status;
}

int chatrtc_ask_rate(chatrtc* c, chatrtc_ask* a) {
  return chatrtc_rate_take(c, a->now_ms, a->join.from);
}

static int chatrtc_ask_slot(chatrtc* c, chatrtc_ask* a) {
  return chatrtc_make_slot(c, a->now_ms, a->join.from);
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

int chatrtc_ask_body(chatrtc_ask* a, wired_span* line) {
  usz nl = bytes_find(a->body, 0, '\n');
  if (nl == a->body.n) {
    return 0;
  }
  *line  = bytes_sub(a->body, 0, nl);
  a->sdp = bytes_sub(a->body, nl + 1, a->body.n);
  return chatrtc_lines_read(a->sdp, &a->line);
}

static int chatrtc_ask_sdp(chatrtc* c, chatrtc_ask* a) {
  (void)c;
  return chatrtc_ask_body(a, &a->join.token);
}

/* What is checked before the room hears of the join. The slot is last: only
 * a good offer may take one from another. */
static const chatrtc_check chatrtc_asks[] = {
    {chatrtc_ask_rate, 429, "rate-limited"},
    {chatrtc_ask_query, 400, "bad-query"},
    {chatrtc_ask_sdp, 400, "bad-offer"},
    {chatrtc_ask_slot, 503, "no-slot"}};

void chatrtc_key_line(const chatrtc_sess* s, wired_obuf* out) {
  char b[2 * CHATRTC_KEY_LEN + 1];
  usz  n = wired_hex_encode(b, sizeof b, wired_span_of(s->key, sizeof s->key));
  out->len = 0;
  wired_obuf_put(out, wired_span_of((const u8*)b, n));
  wired_obuf_put(out, wired_span_cstr("\n"));
}

/* The browser's peer, or -1; out = the whole answer. */
static int chatrtc_accept(
    chatrtc* c, chatrtc_sess* s, const chatrtc_ask* a, wired_obuf* out) {
  if (!rng_bytes(s->key, sizeof s->key)) {
    return -1;
  }
  chatrtc_key_line(s, out);
  return c->media.accept(c->media.ctx, a->now_ms, a->sdp, out);
}

static u16 chatrtc_connect(
    chatrtc* c, chatrtc_sess* s, const chatrtc_ask* a, wired_obuf* out) {
  int peer = chatrtc_accept(c, s, a, out);
  if (peer < 0) {
    chatrtc_end(c, s);
    return chatrtc_say(out, 503, wired_span_cstr("no-slot"));
  }
  chatrtc_bind(s, (usz)peer, &a->line);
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

u16 chatrtc_checked(
    chatrtc*             c,
    chatrtc_ask*         a,
    const chatrtc_check* k,
    usz                  n,
    wired_obuf*          out) {
  for (usz i = 0; i < n; i++) {
    if (!k[i].ok(c, a)) {
      return chatrtc_say(out, k[i].status, wired_span_cstr(k[i].why));
    }
  }
  return 200;
}

static u16 chatrtc_first(chatrtc* c, chatrtc_ask* a, wired_obuf* out) {
  u16 st = chatrtc_checked(
      c, a, chatrtc_asks, sizeof chatrtc_asks / sizeof chatrtc_asks[0], out);
  return st == 200 ? chatrtc_admit(c, a, out) : st;
}

u16 chatrtc_offer(
    chatrtc* c, u64 now_ms, const wired_post_req* rq, wired_obuf* out) {
  chatrtc_ask a = {
      .now_ms    = now_ms,
      .target    = rq->target,
      .body      = rq->body,
      .join.from = chatrtc_from_key(rq->addr)};
  return chatrtc_query(a.target, "again").n ? chatrtc_again(c, &a, out)
                                            : chatrtc_first(c, &a, out);
}
