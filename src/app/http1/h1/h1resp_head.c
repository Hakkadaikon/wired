#include "app/http1/h1/h1resp_impl.h"

/* Status line, interim responses and the body framing (RFC 9112 4, 6.3). */

static int h1resp_pat_at(u8 c, char p);
static int h1resp_pat_ok(wired_span l);
static int h1resp_tail_ok(wired_span l);
static int h1resp_status_ok(wired_span l);
static u16 h1resp_code(wired_span l);
static int h1resp_nobody(u16 status);
static int h1resp_empty(u8 st, u64 left);
static u8  h1resp_hdr_end(h1resp* r);

/* RFC 9112 4: HTTP-version ("HTTP/1." DIGIT, the name case-sensitive)
 * SP 3DIGIT; '#' stands for a digit. Then SP and the reason phrase (not
 * read), or the line's end: the grammar requires the SP, but servers omit
 * it with an empty reason and curl and Go accept that. */
static const char h1resp_pat[] = "HTTP/1.# ###";
#define H1RESP_PAT_LEN (sizeof(h1resp_pat) - 1)

/* RFC 9112 6.3, indexed by has_te * 2 + has_cl: neither -> until the
 * close (rule 8), Content-Length (rule 6), chunked (rule 4), both -> an
 * error (rule 3: the framing is ambiguous, a smuggling vector). */
static const u8 h1resp_framing[4] = {
    H1RESP_ST_BODY_CLOSE,
    H1RESP_ST_BODY_CL,
    H1RESP_ST_CHUNK_SIZE,
    H1RESP_ST_ERR,
};

static int h1resp_pat_at(u8 c, char p) {
  return p == '#' ? ascii_dec(c) >= 0 : c == (u8)p;
}

static int h1resp_pat_ok(wired_span l) {
  int ok = l.n >= H1RESP_PAT_LEN;
  for (usz i = 0; ok && i < H1RESP_PAT_LEN; i++) {
    ok = h1resp_pat_at(l.p[i], h1resp_pat[i]);
  }
  return ok;
}

static int h1resp_tail_ok(wired_span l) {
  return l.n == H1RESP_PAT_LEN || l.p[H1RESP_PAT_LEN] == ' ';
}

static int h1resp_status_ok(wired_span l) {
  return h1resp_pat_ok(l) && h1resp_tail_ok(l);
}

/* The status code, 100..599 (RFC 9110 15), or 0. */
static u16 h1resp_code(wired_span l) {
  u32 c;
  if (!h1resp_status_ok(l)) {
    return 0;
  }
  c = (u32)(ascii_dec(l.p[9]) * 100 + ascii_dec(l.p[10]) * 10 +
            ascii_dec(l.p[11]));
  return (u16)(c - 100 < 500 ? c : 0);
}

u8 h1resp_on_status(h1resp* r, wired_span l) {
  r->status = h1resp_code(l);
  if (r->status == 0) {
    return H1RESP_ST_ERR;
  }
  r->http10 = l.p[7] == '0';
  return r->status < 200 ? H1RESP_ST_SKIP1XX : H1RESP_ST_HDR;
}

/* Interim 1xx fields are skipped; its empty line starts the next
 * response's status line (RFC 9110 15.2). */
u8 h1resp_on_skip1xx(h1resp* r, wired_span l) {
  (void)r;
  return l.n == 0 ? H1RESP_ST_STATUS : H1RESP_ST_SKIP1XX;
}

/* RFC 9112 6.3 rule 1: 204 and 304 end at the empty line. */
static int h1resp_nobody(u16 status) { return status == 204 || status == 304; }

static int h1resp_empty(u8 st, u64 left) {
  return st == H1RESP_ST_BODY_CL && left == 0;
}

static u8 h1resp_hdr_end(h1resp* r) {
  u8 st   = h1resp_framing[r->has_te * 2 + r->has_cl];
  r->left = r->cl;
  if (h1resp_nobody(r->status)) {
    return H1RESP_ST_DONE;
  }
  return h1resp_empty(st, r->left) ? H1RESP_ST_DONE : st;
}

u8 h1resp_on_hdr(h1resp* r, wired_span l) {
  return l.n == 0 ? h1resp_hdr_end(r) : h1resp_field_line(r, l);
}
