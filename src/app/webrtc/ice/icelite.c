#include "app/webrtc/ice/icelite.h"

#include "app/webrtc/ice/icelite_impl.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "common/platform/rng/rng.h"
#include "crypto/symmetric/hash/hash/sha256.h"

/* RFC 8839 5.1 ice-char; 64 of them, so 6 random bits each. */
static const u8 icelite_char[64 + 1] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void icelite_chars(u8* out, const u8* rnd, usz n) {
  for (usz i = 0; i < n; i++) {
    out[i] = icelite_char[rnd[i] & 63];
  }
}

static int icelite_draw(icelite_cred* c, u32 gen) {
  u8  rnd[ICELITE_UFRAG + ICELITE_PWD];
  int ok = rng_bytes(rnd, sizeof rnd);
  if (ok) {
    icelite_chars(c->ufrag, rnd, ICELITE_UFRAG);
    icelite_chars(c->pwd, rnd + ICELITE_UFRAG, ICELITE_PWD);
    c->gen = gen;
  }
  bytes_wipe(rnd, sizeof rnd);
  return ok;
}

int icelite_init(icelite* a) {
  bytes_memset(a, 0, sizeof *a);
  return icelite_draw(&a->cur, 1);
}

static int icelite_is_char(u8 c) {
  return bytes_find(wired_span_of(icelite_char, 64), 0, c) < 64;
}

/* min to 256 ice-chars (RFC 8839 5.4). */
static int icelite_text_ok(wired_span s, usz min) {
  usz i = 0;
  while (i < s.n && icelite_is_char(s.p[i])) {
    i++;
  }
  return (i == s.n) & (s.n >= min) & (s.n <= 256);
}

/* ':' is no ice-char, so no two pairs of values hash the same text. */
static void icelite_digest(wired_span ufrag, wired_span pwd, u8 out[32]) {
  sha256_ctx s;
  sha256_init(&s);
  sha256_update(&s, ufrag.p, ufrag.n);
  sha256_update(&s, (const u8*)":", 1);
  sha256_update(&s, pwd.p, pwd.n);
  sha256_final(&s, out);
}

/* RFC 8445 9: new ufrag and password; the pairs stay until the peer has
 * nominated under them. */
static int icelite_restart(icelite* a) {
  icelite_cred c;
  if (!icelite_draw(&c, a->cur.gen + 1)) {
    return 0;
  }
  a->old = a->cur;
  a->cur = c;
  bytes_wipe(&c, sizeof c);
  return ICELITE_RESTARTED;
}

static int icelite_remote_new(const icelite* a, const u8 d[32]) {
  return a->have_remote && ct_diff32(a->remote, d);
}

/* Take the digest of sound credentials: 1, or ICELITE_RESTARTED, or 0. */
static int icelite_adopt(icelite* a, const u8 d[32]) {
  int r = icelite_remote_new(a, d) ? icelite_restart(a) : 1;
  if (r) {
    bytes_memcpy(a->remote, d, sizeof a->remote);
    a->have_remote = 1;
  }
  return r;
}

int icelite_set_remote(icelite* a, wired_span ufrag, wired_span pwd) {
  u8 d[32];
  if (!icelite_text_ok(ufrag, 4) || !icelite_text_ok(pwd, 22)) {
    return 0;
  }
  icelite_digest(ufrag, pwd, d);
  return icelite_adopt(a, d);
}

wired_span icelite_ufrag(const icelite* a) {
  return wired_span_of(a->cur.ufrag, ICELITE_UFRAG);
}

wired_span icelite_pwd(const icelite* a) {
  return wired_span_of(a->cur.pwd, ICELITE_PWD);
}

static int icelite_cred_is(const icelite_cred* c, wired_span ours) {
  return c->gen && bytes_span_eq(ours, wired_span_of(c->ufrag, ICELITE_UFRAG));
}

const icelite_cred* icelite_cred_of(const icelite* a, wired_span ours) {
  if (icelite_cred_is(&a->cur, ours)) {
    return &a->cur;
  }
  return icelite_cred_is(&a->old, ours) ? &a->old : 0;
}

int icelite_owns(const icelite* a, wired_span ours) {
  return icelite_cred_of(a, ours) != 0;
}
