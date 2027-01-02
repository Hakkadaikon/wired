#include "app/http1/h1/h1post.h"

#include "app/http1/ws/wshs_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "common/fmt/fmt.h"

/* RFC 9112 POST head and answer, over the line and field readers of the
 * WebSocket handshake (wshs_impl.h). */

/* The fields read here; each may occur once. */
enum {
  H1POST_F_HOST,
  H1POST_F_ORIGIN,
  H1POST_F_LEN,
  H1POST_F_TE,
  H1POST_F_EXPECT,
  H1POST_F_N
};

static const char* const h1post_names[H1POST_F_N] = {
    "host", "origin", "content-length", "transfer-encoding", "expect"};

/* The index of name in h1post_names, or H1POST_F_N. */
static usz h1post_which(wired_span name) {
  usz i = 0;
  while (i < H1POST_F_N &&
         !ascii_dns_eq(name, wired_span_cstr(h1post_names[i]))) {
    i++;
  }
  return i;
}

/* A second Host is a 400 (RFC 9112 3.2), a second Content-Length unframed
 * (6.3); the others are single-valued here. */
static int h1post_keep(wired_span* f, usz i, wired_span v) {
  if (i == H1POST_F_N) {
    return 1;
  }
  if (f[i].p) {
    return 0;
  }
  f[i] = v;
  return 1;
}

static int h1post_field(wired_span hd, usz* off, wired_span* f) {
  wired_span l, name, v;
  return wshs_line(hd, off, &l) && wshs_split(l, &name, &v) &&
         h1post_keep(f, h1post_which(name), v);
}

static u16 h1post_counted(int ok, usz n) {
  if (!ok) {
    return 400;
  }
  return n > WSHS_FIELDS_MAX ? 431 : H1POST_OK;
}

static u16 h1post_fields(wired_span hd, usz off, wired_span* f) {
  int ok = 1;
  usz n  = 0;
  while (ok && off < hd.n) {
    ok = h1post_field(hd, &off, f);
    n++;
  }
  return h1post_counted(ok, n);
}

/* RFC 9110 8.6: 1*DIGIT, cut at one above the cap. */
static int h1post_len(wired_span v, usz* len) {
  int ok = v.n > 0;
  *len   = 0;
  for (usz i = 0; i < v.n; i++) {
    int d = ascii_dec(v.p[i]);
    ok &= d >= 0;
    *len = (usz)u64_min(*len * 10 + (usz)(d & 15), H1POST_BODY_MAX + 1);
  }
  return ok;
}

/* RFC 9112 6.3: Transfer-Encoding beside Content-Length is an attack or a
 * broken client; without a length there is no framing read here. */
static int h1post_framed(const wired_span* f, usz* len) {
  return !f[H1POST_F_TE].p && h1post_len(f[H1POST_F_LEN], len);
}

static u16 h1post_framing(const wired_span* f, usz* len) {
  if (!f[H1POST_F_LEN].p) {
    return 411;
  }
  return h1post_framed(f, len) ? H1POST_OK : 400;
}

static u16 h1post_final(const wired_span* f, h1post* h) {
  if (!f[H1POST_F_HOST].p) {
    return 400;
  }
  h->rq.host   = f[H1POST_F_HOST];
  h->rq.origin = f[H1POST_F_ORIGIN];
  h->expect    = wshs_list_has(f[H1POST_F_EXPECT], "100-continue");
  return h1post_framing(f, &h->len);
}

static int h1post_first(wired_span hd, usz* off, wired_span* target) {
  wired_span l;
  return wshs_line(hd, off, &l) && wshs_reqline(l, "POST", target);
}

/* hd: the head up to and including the last field line's CRLF. */
static u16 h1post_lines(wired_span hd, h1post* h) {
  wired_span f[H1POST_F_N] = {{0, 0}};
  usz        off           = 0;
  u16        r;
  if (!h1post_first(hd, &off, &h->rq.target)) {
    return 400;
  }
  r = h1post_fields(hd, off, f);
  return r == H1POST_OK ? h1post_final(f, h) : r;
}

static const u16 h1post_end[] = {
    [WSHS_NEED_MORE] = H1POST_MORE, [WSHS_OK] = H1POST_OK, [WSHS_431] = 431};

u16 h1post_head(wired_span head, usz* scan, h1post* h) {
  usz end;
  u16 r = h1post_end[wshs_head_end(head, scan, &end)];
  bytes_memset(h, 0, sizeof *h);
  if (r != H1POST_OK) {
    return r;
  }
  h->head_n = end + 4;
  return h1post_lines(bytes_sub(head, 0, end + 2), h);
}

/* lit when v is not 0, else nothing. */
static wired_span h1post_if(usz v, const char* lit) {
  wired_span s = wired_span_cstr(lit);
  s.n *= (usz)(v > 0);
  return s;
}

/* The reason phrase is left out (RFC 9112 4). Vary: the answer depends on
 * the Origin it echoes (RFC 9110 12.5.5). */
usz h1post_put(
    wired_obuf* out,
    u16         status,
    const char* ctype,
    wired_span  origin,
    usz         body_n) {
  char       b[96];
  wired_span t       = wired_span_cstr(ctype ? ctype : "");
  wired_span part[8] = {
      {(const u8*)b, 0},
      h1post_if(t.n, "Content-Type: "),
      t,
      h1post_if(t.n, "\r\n"),
      h1post_if(origin.n, "Access-Control-Allow-Origin: "),
      origin,
      h1post_if(origin.n, "\r\nVary: Origin\r\n"),
      wired_span_cstr("\r\n"),
  };
  part[0].n = wired_snprintf(
      b, sizeof b,
      "HTTP/1.1 %u \r\nConnection: close\r\nContent-Length: %u\r\n",
      (u32)status, (u32)body_n);
  return wshs_put_all(out, part, 8);
}
