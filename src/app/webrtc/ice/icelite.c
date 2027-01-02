#include "app/webrtc/ice/icelite.h"

#include "app/webrtc/ice/icelite_impl.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/rng/rng.h"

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
  return rng_bytes(a->tie, sizeof a->tie) && icelite_draw(&a->cur, 1);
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

/* RFC 8445 9: new ufrag and password; the pairs stay until the peer has
 * nominated under them. */
static int icelite_restart(icelite* a) {
  icelite_cred c;
  if (!icelite_draw(&c, a->cur.gen + 1)) {
    return 0;
  }
  a->old      = a->cur;
  a->cur      = c;
  a->pend.gen = 0;
  bytes_wipe(&c, sizeof c);
  return ICELITE_RESTARTED;
}

static int icelite_remote_is(
    const icelite_remote* r, wired_span ufrag, wired_span pwd) {
  return bytes_span_eq(ufrag, wired_span_of(r->ufrag, r->ufrag_n)) &&
         bytes_span_eq(pwd, wired_span_of(r->pwd, r->pwd_n));
}

static void icelite_keep(icelite_remote* r, wired_span ufrag, wired_span pwd) {
  bytes_memcpy(r->ufrag, ufrag.p, ufrag.n);
  bytes_memcpy(r->pwd, pwd.p, pwd.n);
  r->ufrag_n = (u16)ufrag.n;
  r->pwd_n   = (u16)pwd.n;
}

static int icelite_remote_ok(wired_span ufrag, wired_span pwd) {
  return icelite_text_ok(ufrag, 4) && icelite_text_ok(pwd, 22);
}

/* 1 for the first credentials and for the same again, else a restart. */
static int icelite_renew(icelite* a, wired_span ufrag, wired_span pwd) {
  if (!a->remote.ufrag_n || icelite_remote_is(&a->remote, ufrag, pwd)) {
    return 1;
  }
  return icelite_restart(a);
}

int icelite_set_remote(icelite* a, wired_span ufrag, wired_span pwd) {
  int r = icelite_remote_ok(ufrag, pwd) ? icelite_renew(a, ufrag, pwd) : 0;
  if (r) {
    icelite_keep(&a->remote, ufrag, pwd);
  }
  return r;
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
