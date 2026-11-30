#include "app/http1/h1/h1resp_impl.h"

/* Byte-driven: every input byte goes through the handler of the current
 * state, so a response split anywhere parses exactly as in one piece. */

typedef u8 (*h1resp_byte_fn)(h1resp* r, u8 b);
typedef u8 (*h1resp_line_fn)(h1resp* r, wired_span line);

static int h1resp_put(h1resp* r, u8 b);
static u8  h1resp_counted(h1resp* r, u8 b);
static u8  h1resp_close_byte(h1resp* r, u8 b);
static int h1resp_full(const h1resp* r);
static int h1resp_crlf(wired_span l);
static u8  h1resp_eol(h1resp* r);
static u8  h1resp_lbyte(h1resp* r, u8 b);
static int h1resp_busy(const h1resp* r, usz i, usz n);
static int h1resp_close_ok(const h1resp* r, int close_notify);

static const h1resp_byte_fn h1resp_on_byte[H1RESP_ST_DONE] = {
    h1resp_lbyte,   h1resp_lbyte,      h1resp_lbyte,
    h1resp_lbyte,   h1resp_lbyte,      h1resp_lbyte,
    h1resp_counted, h1resp_close_byte, h1resp_counted,
};

static const h1resp_line_fn h1resp_on_line[H1RESP_ST_BODY_CL] = {
    h1resp_on_status,     h1resp_on_hdr,        h1resp_on_skip1xx,
    h1resp_on_chunk_size, h1resp_on_chunk_crlf, h1resp_on_trailer,
};

/* 1 for the line states whose bytes count toward H1RESP_HDR_MAX: the
 * header blocks and the trailer section, not the chunk framing lines. */
static const u8 h1resp_blk_of[H1RESP_ST_BODY_CL] = {1, 1, 1, 0, 0, 1};

/* The longest line, CRLF included, each line state takes. */
static const usz h1resp_line_cap[H1RESP_ST_BODY_CL] = {
    H1RESP_HDR_MAX,        H1RESP_HDR_MAX,        H1RESP_HDR_MAX,
    H1RESP_CHUNK_LINE_MAX, H1RESP_CHUNK_LINE_MAX, H1RESP_HDR_MAX,
};

/* Where a counted body goes once its last byte is in. */
static const u8 h1resp_after[H1RESP_ST_DONE] = {
    [H1RESP_ST_BODY_CL]    = H1RESP_ST_DONE,
    [H1RESP_ST_CHUNK_DATA] = H1RESP_ST_CHUNK_CRLF,
};

static const int h1resp_res[H1RESP_ST_N] = {
    [H1RESP_ST_DONE] = H1RESP_DONE,
    [H1RESP_ST_ERR]  = H1RESP_ERR,
};

/* One body byte into the caller buffer; 0 when it is full (body cap). */
static int h1resp_put(h1resp* r, u8 b) {
  if (r->len == r->body.n) {
    return 0;
  }
  r->body.p[r->len++] = b;
  return 1;
}

/* Content-Length body or chunk-data: left (> 0) bytes to go. */
static u8 h1resp_counted(h1resp* r, u8 b) {
  if (!h1resp_put(r, b)) {
    return H1RESP_ST_ERR;
  }
  r->left--;
  return r->left == 0 ? h1resp_after[r->st] : r->st;
}

static u8 h1resp_close_byte(h1resp* r, u8 b) {
  return h1resp_put(r, b) ? r->st : H1RESP_ST_ERR;
}

static int h1resp_full(const h1resp* r) {
  return r->ln == h1resp_line_cap[r->st] || r->blk > H1RESP_HDR_MAX;
}

/* RFC 9112 2.2: lines end in CRLF; a bare LF is not taken as one. */
static int h1resp_crlf(wired_span l) { return l.n > 0 && l.p[l.n - 1] == '\r'; }

static u8 h1resp_eol(h1resp* r) {
  wired_span l = wired_span_of(r->line, r->ln - 1);
  r->ln        = 0;
  if (!h1resp_crlf(l)) {
    return H1RESP_ST_ERR;
  }
  l.n--;
  return h1resp_on_line[r->st](r, l);
}

static u8 h1resp_lbyte(h1resp* r, u8 b) {
  r->blk += h1resp_blk_of[r->st];
  if (h1resp_full(r)) {
    return H1RESP_ST_ERR;
  }
  r->line[r->ln++] = b;
  return b == '\n' ? h1resp_eol(r) : r->st;
}

static int h1resp_busy(const h1resp* r, usz i, usz n) {
  return i < n && r->st < H1RESP_ST_DONE;
}

/* RFC 9112 9.8: a body with neither chunked nor Content-Length is
 * complete only after a valid TLS closure alert (close_notify). */
static int h1resp_close_ok(const h1resp* r, int close_notify) {
  return r->st == H1RESP_ST_BODY_CLOSE && close_notify;
}

void h1resp_init(h1resp* r, wired_mspan body) {
  bytes_memset(r, 0, sizeof(*r));
  r->body = body;
}

int h1resp_take(h1resp* r, wired_span in) {
  for (usz i = 0; h1resp_busy(r, i, in.n); i++) {
    r->st = h1resp_on_byte[r->st](r, in.p[i]);
  }
  return h1resp_res[r->st];
}

int h1resp_eof(h1resp* r, int close_notify) {
  if (h1resp_close_ok(r, close_notify)) {
    r->st = H1RESP_ST_DONE;
  }
  if (r->st != H1RESP_ST_DONE) {
    r->st = H1RESP_ST_ERR;
  }
  return h1resp_res[r->st];
}
