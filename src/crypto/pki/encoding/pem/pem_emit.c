#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "crypto/pki/encoding/pem/pem_impl.h"

static int pem_emit_fits(const wired_obuf* der, usz n);
static int pem_emit(wired_obuf* der, u32 acc, usz n);
static int pem_quad_ok(const u8 q[4]);
static int pem_flush(const u8 q[4], wired_obuf* der);
static int pem_take(u8 code, u8* q, usz* qn, wired_obuf* der);
static int pem_step(u8 c, u8* q, usz* qn, wired_obuf* der);
static int pem_done(int ok, usz qn);

/* Whether n bytes fit both der's capacity and the shift_by lookup below. */
static int pem_emit_fits(const wired_obuf* der, usz n) {
  return n <= 3 && der->len + n <= der->cap;
}

/* Append n bytes (1..3) of the 24-bit group acc to der, high byte first. */
static int pem_emit(wired_obuf* der, u32 acc, usz n) {
  static const u8 shift_by[3] = {16, 8, 0};
  if (!pem_emit_fits(der, n)) {
    return 0;
  }
  for (usz i = 0; i < n; i++) {
    der->p[der->len + i] = (u8)(acc >> shift_by[i]);
  }
  der->len += n;
  return 1;
}

/* A pad may only sit in the last two positions of a quad, and a pad in the
 * third position must be followed by a pad ("AA=A" is not base64). */
static int pem_quad_ok(const u8 q[4]) {
  return (q[0] < 64) & (q[1] < 64) & ((q[2] < 64) | (q[3] > 63));
}

/* Decode one full quad q (codes 0-63 or 64 = pad) into der. */
static int pem_flush(const u8 q[4], wired_obuf* der) {
  u32 acc = 0;
  usz idx = (usz)(q[2] > 63) * 2 + (usz)(q[3] > 63);
  for (usz i = 0; i < 4; i++) {
    acc = (acc << 6) | (u32)(q[i] & 63);
  }
  if (!pem_quad_ok(q)) {
    return 0;
  }
  return pem_emit(der, acc, pem_quad_n[idx]);
}

static int pem_take(u8 code, u8* q, usz* qn, wired_obuf* der) {
  q[(*qn)++] = code;
  if (*qn < 4) {
    return 1;
  }
  *qn = 0;
  return pem_flush(q, der);
}

/* The two branches here key on line structure (CR/LF) and on malformed
 * input, never on a decoded sextet value: a 0-63 code flows into pem_take's
 * arithmetic only. */
static int pem_step(u8 c, u8* q, usz* qn, wired_obuf* der) {
  u8 code = pem_b64_code(c);
  if (code == 65) {
    return 1; /* CR/LF between the wrapped lines */
  }
  if (code == PEM_B64_INVALID) {
    return 0;
  }
  return pem_take(code, q, qn, der);
}

/* All input consumed without error and no partial quad left over. */
static int pem_done(int ok, usz qn) { return ok == 1 && qn == 0; }

/* RFC 4648 4: decode the base64 body (padded quads, CR/LF ignored). */
int pem_b64_decode(wired_span body, wired_obuf* der) {
  u8  q[4];
  usz qn = 0, i = 0;
  int ok = 1;
  while (ok == 1 && i < body.n) {
    ok = pem_step(body.p[i++], q, &qn, der);
  }
  return pem_done(ok, qn);
}

int wired_pem_next(
    wired_span text, usz* at, wired_span* label, wired_obuf* der) {
  usz body, e;
  if (!pem_head(text, *at, label, &body)) {
    return 0;
  }
  if (!pem_find(text, body, wired_span_of(pem_end_tag, 9), &e)) {
    return 0;
  }
  *at = pem_line_end(text, e);
  return pem_b64_decode(wired_span_of(text.p + body, e - body), der);
}

/* RFC 4648 4: the character of sextet v (0-63) by arithmetic, no table
 * index or branch on v: each step adds the gap to the next alphabet run
 * once v passes that run's start ((u32)(edge - v) >> 8 is all ones then). */
static u8 pem_b64_char(u32 v) {
  u32 c = v + 'A';
  c += ((u32)(25 - v) >> 8) & 6;
  c -= ((u32)(51 - v) >> 8) & 75;
  c -= ((u32)(61 - v) >> 8) & 15;
  c += ((u32)(62 - v) >> 8) & 3;
  return (u8)c;
}

/* The quad for in[i..i+3) (fewer at the end) written to q, '=' padded. */
static void pem_b64_quad(wired_span in, usz i, u8 q[4]) {
  usz m    = (usz)u64_min(in.n - i, 3);
  u8  b[3] = {0};
  bytes_memcpy(b, in.p + i, m);
  u32 acc = ((u32)b[0] << 16) | ((u32)b[1] << 8) | b[2];
  for (usz j = 0; j < 4; j++) {
    q[j] = pem_b64_char((acc >> (18 - 6 * j)) & 63);
  }
  for (usz j = m + 1; j < 4; j++) {
    q[j] = '=';
  }
}

int pem_b64_encode(wired_span in, wired_obuf* out) {
  usz need = (in.n + 2) / 3 * 4;
  if (!obuf_fits(out, need)) {
    return 0;
  }
  for (usz i = 0; i < in.n; i += 3) {
    pem_b64_quad(in, i, out->p + out->len + i / 3 * 4);
  }
  out->len += need;
  return 1;
}
