/* moqt:// URI canonical form and https mapping (moquri.c);
 * draft-jennings-moq-uri-01 4, RFC 3986 3 / 6.2.2. */

#include "../../examples/moqt_interop/moqiop_authority.c"
#include "test_capture.h"

typedef struct {
  const char* in;
  const char* out; /* 0 = refused */
} mqu_vec;

/* Shared with the frontend suite; keep both verbatim. */
static const mqu_vec mqu_vecs[] = {
    {"moqt://Example.COM/app", "moqt://example.com:443/app"},
    {"MOQT://example.com", "moqt://example.com:443"},
    {"moqt://example.com./x", "moqt://example.com:443/x"},
    {"moqt://example.com../x", 0},
    {"moqt://example.com:0443/a", "moqt://example.com:443/a"},
    {"moqt://example.com:/a", "moqt://example.com:443/a"},
    {"moqt://example.com:4433/a?b=1#frag:x", "moqt://example.com:4433/a?b=1"},
    {"moqt://ex%41mple.com/%7euser/%2f", "moqt://example.com:443/~user/%2F"},
    {"moqt://example.com/a/../b/./c", "moqt://example.com:443/a/../b/./c"},
    {"moqt://example.com/.well-known/moqt",
     "moqt://example.com:443/.well-known/moqt"},
    {"moqt://192.0.2.1:4433", "moqt://192.0.2.1:4433"},
    {"moqt://[2001:DB8::1]:8443/", "moqt://[2001:db8::1]:8443/"},
    {"moqt://[fe80::1%25eth0]/", 0},
    {"moqt://[v1.x]/", 0},
    {"moqt://user@example.com/", 0},
    {"moqt:///path", 0},
    {"moqt://.:443/", 0},
    {"moqt://ex%C3%A4mple.com/", 0},
    {"moqt://ex\xC3\xA4mple.com/", 0},
    {"moqt://example.com:65536/", 0},
    {"moqt://example.com/%zz", 0},
    {"https://example.com/", 0},
    {"moqt://a%3ab.com", "moqt://a%3Ab.com:443"},
    {"moqt://a%00b.com/", 0},
    {"moqt://a%20b.com/", 0},
    {"moqt://exa mple.com/", 0},
    {"moqt://h/a b", 0},
    {"moqt://h:65535", "moqt://h:65535"},
    {"moqt://h:0", "moqt://h:0"},
    {"moqt://h:000", "moqt://h:0"},
    {"moqt://h?x", "moqt://h:443?x"},
    {"moqt://h#f", "moqt://h:443"},
    {"moqt://h%2E", "moqt://h:443"},
    {"moqt://h%2E%2E", 0},
    {"moqt://h/A%41?B=C", "moqt://h:443/AA?B=C"},
};

static wired_span mqu_s(const char* s) {
  return wired_span_of((const u8*)s, wired_cstr_len(s));
}

static int mqu_is(const u8* got, usz n, const char* want) {
  return bytes_span_eq(wired_span_of(got, n), mqu_s(want));
}

/* Every vector, then the canonical output again (idempotence). */
static void test_moquri_vecs(void) {
  u8 b[WIRED_MOQURI_CAP];
  u8 b2[WIRED_MOQURI_CAP];
  for (usz i = 0; i < sizeof mqu_vecs / sizeof mqu_vecs[0]; i++) {
    const mqu_vec* v = &mqu_vecs[i];
    usz            n = wired_moquri_canon(mqu_s(v->in), b, sizeof b);
    if (!v->out) {
      CHECK(n == 0);
      CHECK(wired_moquri_to_https(mqu_s(v->in), b, sizeof b) == 0);
      continue;
    }
    CHECK(mqu_is(b, n, v->out));
    CHECK(mqu_is(
        b2, wired_moquri_canon(wired_span_of(b, n), b2, sizeof b2), v->out));
  }
}

/* 255-byte host accepted, 256 refused (RFC 3986 3.2.2 / RFC 1034 3.1). */
static void test_moquri_host_len(void) {
  u8 in[7 + 256];
  u8 out[WIRED_MOQURI_CAP];
  bytes_memcpy(in, "moqt://", 7);
  bytes_memset(in + 7, 'a', 256);
  CHECK(
      wired_moquri_canon(wired_span_of(in, 7 + 255), out, sizeof out) ==
      7 + 255 + 4);
  CHECK(wired_moquri_canon(wired_span_of(in, 7 + 256), out, sizeof out) == 0);
  CHECK(wired_moquri_canon(wired_span_of(in, 0), out, sizeof out) == 0);
  CHECK(wired_moquri_canon(wired_span_of(in, 6), out, sizeof out) == 0);
  CHECK(wired_moquri_canon(mqu_s("moqt://h#a b"), out, sizeof out) == 0);
  in[7 + 255] = '.';
  CHECK(
      wired_moquri_canon(wired_span_of(in, 7 + 256), out, sizeof out) ==
      7 + 255 + 4);
  CHECK(out[7 + 255] == ':');
}

/* The host length is counted after %XX decoding. */
static void test_moquri_host_pct(void) {
  u8 in[7 + 3 + 255];
  u8 out[WIRED_MOQURI_CAP];
  bytes_memcpy(in, "moqt://%41", 10);
  bytes_memset(in + 10, 'a', 255);
  CHECK(
      wired_moquri_canon(wired_span_of(in, 10 + 254), out, sizeof out) ==
      7 + 255 + 4);
  CHECK(wired_moquri_canon(wired_span_of(in, 10 + 255), out, sizeof out) == 0);
}

/* cap one byte short of the output refuses, for every entry point. */
static void test_moquri_fit(void) {
  u8         b[WIRED_MOQURI_CAP];
  wired_span u = mqu_s("moqt://Example.COM/app");
  CHECK(wired_moquri_canon(u, b, 26) == 26);
  CHECK(wired_moquri_canon(u, b, 25) == 0);
  CHECK(wired_moquri_to_https(u, b, 23) == 23);
  CHECK(wired_moquri_to_https(u, b, 22) == 0);
  CHECK(wired_moquri_authority_canon(mqu_s("h:1"), b, 3) == 3);
  CHECK(wired_moquri_authority_canon(mqu_s("h:1"), b, 2) == 0);
}

/* WIRED_MOQURI_CAP bounds the output even when the caller's buffer is
 * larger: 1024 bytes accepted, 1025 refused. */
static void test_moquri_cap(void) {
  u8 in[4096];
  u8 out[4096];
  bytes_memcpy(in, "moqt://h:1/", 11);
  bytes_memset(in + 11, 'a', 2000);
  CHECK(wired_moquri_canon(wired_span_of(in, 1024), out, sizeof out) == 1024);
  CHECK(wired_moquri_canon(wired_span_of(in, 1025), out, sizeof out) == 0);
  CHECK(wired_moquri_canon(wired_span_of(in, 2011), out, sizeof out) == 0);
  CHECK(
      wired_moquri_to_https(wired_span_of(in, 1023), out, sizeof out) == 1024);
  CHECK(wired_moquri_to_https(wired_span_of(in, 1024), out, sizeof out) == 0);
}

static void test_moquri_https(void) {
  u8  b[WIRED_MOQURI_CAP];
  usz n =
      wired_moquri_to_https(mqu_s("moqt://Example.com:443/app?x"), b, sizeof b);
  CHECK(mqu_is(b, n, "https://example.com/app?x"));
  n = wired_moquri_to_https(mqu_s("moqt://example.com:4433"), b, sizeof b);
  CHECK(mqu_is(b, n, "https://example.com:4433"));
  n = wired_moquri_to_https(mqu_s("moqt://[::1]"), b, sizeof b);
  CHECK(mqu_is(b, n, "https://[::1]"));
}

static void test_moquri_authority(void) {
  u8  b[WIRED_MOQURI_CAP];
  usz n = wired_moquri_authority_canon(mqu_s("EXAMPLE.com.:0443"), b, sizeof b);
  CHECK(mqu_is(b, n, "example.com:443"));
  n = wired_moquri_authority_canon(mqu_s("[::A]"), b, sizeof b);
  CHECK(mqu_is(b, n, "[::a]:443"));
  CHECK(
      wired_moquri_authority_canon(mqu_s("user@example.com"), b, sizeof b) ==
      0);
  CHECK(wired_moquri_authority_canon(mqu_s(""), b, sizeof b) == 0);
}

/* The raw-QUIC AUTHORITY hook: equal canonical host:port, nothing else. */
static void test_moquri_accept(void) {
  wired_moquri_authority a;
  CHECK(wired_moquri_authority_set(&a, mqu_s("moqt://Example.com/x")));
  CHECK(wired_moquri_accept_authority(&a, mqu_s("example.com")));
  CHECK(wired_moquri_accept_authority(&a, mqu_s("EXAMPLE.COM:443")));
  CHECK(wired_moquri_accept_authority(&a, mqu_s("example.com.:0443")));
  CHECK(!wired_moquri_accept_authority(&a, mqu_s("example.com:4433")));
  CHECK(!wired_moquri_accept_authority(&a, mqu_s("user@example.com")));
  CHECK(!wired_moquri_accept_authority(&a, mqu_s("other.com")));
  CHECK(!wired_moquri_accept_authority(&a, mqu_s("ex%C3%A4mple.com")));
  CHECK(!wired_moquri_authority_set(&a, mqu_s("moqt:///x")));
  CHECK(a.n == 0);
  CHECK(!wired_moquri_authority_set(&a, mqu_s("https://a/")));
  CHECK(wired_moquri_authority_set(&a, mqu_s("moqt://[::A]:8443?q")));
  CHECK(wired_moquri_accept_authority(&a, mqu_s("[::a]:8443")));
}

static u32 mqu_verdict(int raw, const char* auth, const moqraw_policy* pol) {
  moqctl_setup m  = {0};
  m.has_authority = auth != 0;
  m.authority     = auth ? mqu_s(auth) : wired_span_of(0, 0);
  return moqraw_setup_verdict(raw, &m, pol);
}

static void test_moquri_verdict(void) {
  wired_moquri_authority a;
  moqraw_policy          pol = {0};
  CHECK(wired_moquri_authority_set(&a, mqu_s("moqt://Example.com/x")));
  pol.accept_authority = wired_moquri_accept_authority;
  pol.ctx              = &a;
  CHECK(mqu_verdict(1, "other.com", &pol) == MOQRAW_CLOSE_INVALID_AUTHORITY);
  CHECK(mqu_verdict(1, "Example.com:443", &pol) == 0);
  CHECK(mqu_verdict(1, 0, &pol) == 0);
  CHECK(mqu_verdict(0, "example.com", &pol) == MOQRAW_CLOSE_INVALID_AUTHORITY);
}

static wired_moqt_hub mqu_hub;
static int            mqu_exit; /* the child's exit code */

/* --authority in a child process: its exit code, 2 when it ran on. */
static void mqu_policy_child(void* argv) {
  int status = 0;
  i64 pid    = wired_arch_fork();
  if (pid == 0) {
    moqiop_authority_policy(&mqu_hub, 3, argv);
    wired_arch_exit_group(2);
  }
  wired_arch_wait4(pid, &status, 0, 0);
  mqu_exit = (status >> 8) & 0xff;
}

/* S-107: moqt_interop's --authority. A moqt:// value arms the hub's raw
 * policy; absent leaves it off; any other value dies at startup. */
static void test_moquri_authority_flag(void) {
  char* ok[]   = {"wired_server", "--authority", "moqt://Example.com", 0, 0};
  char* bad[]  = {"wired_server", "--authority", "https://example.com", 0, 0};
  char* none[] = {"wired_server", 0, 0};
  char  log[64];
  moqiop_authority_policy(&mqu_hub, 1, none);
  CHECK(mqu_hub.raw_policy.accept_authority == 0);
  moqiop_authority_policy(&mqu_hub, 3, ok);
  CHECK(mqu_verdict(1, "example.com:443", &mqu_hub.raw_policy) == 0);
  CHECK(mqu_verdict(1, "other.com", &mqu_hub.raw_policy) != 0);
  capture_stderr(mqu_policy_child, bad, log, sizeof log);
  CHECK(mqu_exit == 1);
  CHECK(wired_cstr_eq(log, "--authority: not a moqt:// URI\n"));
}

void test_moquri(void) {
  test_moquri_accept();
  test_moquri_verdict();
  test_moquri_authority_flag();
  test_moquri_vecs();
  test_moquri_host_len();
  test_moquri_host_pct();
  test_moquri_fit();
  test_moquri_cap();
  test_moquri_https();
  test_moquri_authority();
}
