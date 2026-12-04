/* moqt_chat's NIP-05 client (examples/moqt_chat/server/nip05/): which
 * identifiers are safe in the lookup URL, the lookup verdicts and ranks,
 * and the abort of a lookup whose room stopped verifying. */
#include "chat_fixture.h"

/* A NIP-05 that could leave the URL's host or query is refused and no
 * lookup is queued for it; a good one queues exactly its URL, lowercased. */
static void test_chatroom_nip05_chars(void) {
  static chatnip05         c;
  static const char* const bad[] = {
      "a\nb@d1.x", "a b@d1.x",      "a@b@d1.x",     "@d1.x",
      "a@",        "a@d1.x\nok",    "a@d_1.x",      "a\r@d1.x",
      "a%41@d1.x", "\xc3\xa9@d1.x", "a@d\xc3\xa9.x"};
  chatroom_who nul = chr_create(CHR_RA, chrfx_pk1, "", 0);
  chr_init();
  chr_t.rooms.ports.ask = chatnip05_ask;
  chr_t.rooms.ports.ctx = &c;
  for (usz i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    CHECK(
        chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, bad[i], 0)) ==
        CHATROOM_R_UNAUTHORIZED);
  }
  nul.nip05 = wired_span_of((const u8*)"a\0b@d1.x", 8); /* NUL inside */
  CHECK(chr_enter(CHR_S(1), nul) == CHATROOM_R_UNAUTHORIZED);
  CHECK(!c.ask[0].queued);
  CHECK(
      chr_enter(
          CHR_S(1), chr_create(CHR_RA, chrfx_pk1, "A.b_c-d@d-1.example", 0)) ==
      CHATROOM_R_NONE);
  CHECK(c.ask[0].queued && c.ask[0].nonce == chr_t.rooms.room[0].nonce);
  CHECK(wired_cstr_eq(
      c.ask[0].url, "https://d-1.example/.well-known/nostr.json?name=a.b_c-d"));
  CHECK(c.ask[0].url_n == wired_cstr_len(c.ask[0].url));
  CHECK(c.ask[0].local_n == 7);
  CHECK(chr_same(c.ask[0].host, chrfx_pk1, CHATROOM_HOST_LEN));
}

static chatnip05 chr_n5;

/* Room A verifying, its lookup queued in chr_n5 (no resolver: 0.0.0.0). */
static void chr_n5_room(const char* nip05) {
  bytes_memset(&chr_n5, 0, sizeof chr_n5);
  chr_init();
  chr_t.rooms.ports.ask = chatnip05_ask;
  chr_t.rooms.ports.ctx = &chr_n5;
  chr_n5.opt.timeout_ms = CHATNIP05_TIMEOUT_MS;
  chr_enter(CHR_S(1), chr_create(CHR_RA, chrfx_pk1, nip05, 0));
}

/* A finished lookup with status and body, as wired_https_step leaves it. */
static void chr_n5_result(int res, u16 status, const char* body) {
  wired_https_req* r   = &chr_n5.ask[0].req;
  chr_n5.ask[0].queued = 0;
  r->stage             = HTTPS_ST_END;
  r->res               = res;
  r->status            = status;
  r->body              = wired_span_cstr(body);
}

static int chr_n5_verdict(int res, u16 status, const char* body) {
  chr_n5_room("alice@d1.example");
  chr_n5_result(res, status, body);
  chatnip05_poll(&chr_n5, &chr_t.rooms, 1001);
  return chr_state(0);
}

/* {"names":{"<name>":"<key>"}} into out. */
static const char* chr_n5_json(
    char* out, usz cap, const char* name, const char* key) {
  usz n = wired_cstr_append(out, cap, 0, wired_span_cstr("{\"names\":{\""));
  n     = wired_cstr_append(out, cap, n, wired_span_cstr(name));
  n     = wired_cstr_append(out, cap, n, wired_span_cstr("\":\""));
  n     = wired_cstr_append(out, cap, n, wired_span_cstr(key));
  wired_cstr_append(out, cap, n, wired_span_cstr("\"}}"));
  return out;
}

/* Only a 200 whose names[local] is the room's host key verifies. */
static void test_chatroom_nip05_verdicts(void) {
  static char ok[128], other[128], wrong[128];
  chr_n5_json(ok, sizeof ok, "alice", chrfx_pk1);
  chr_n5_json(other, sizeof other, "bob", chrfx_pk1);
  chr_n5_json(wrong, sizeof wrong, "alice", CHR_K4);
  CHECK(chr_n5_verdict(WIRED_HTTPS_DONE, 200, ok) == CHATROOM_LIVE);
  CHECK(chr_n5_verdict(WIRED_HTTPS_DONE, 204, ok) == CHATROOM_FREE);
  CHECK(chr_n5_verdict(WIRED_HTTPS_ERR, 302, ok) == CHATROOM_FREE);
  CHECK(chr_n5_verdict(WIRED_HTTPS_ERR, 0, ok) == CHATROOM_FREE);
  /* a 200 whose body failed (cut short, too large) */
  CHECK(chr_n5_verdict(WIRED_HTTPS_ERR, 200, ok) == CHATROOM_FREE);
  CHECK(chr_n5_verdict(WIRED_HTTPS_DONE, 200, wrong) == CHATROOM_FREE);
  CHECK(chr_n5_verdict(WIRED_HTTPS_DONE, 200, other) == CHATROOM_FREE);
  CHECK(
      chr_n5_verdict(WIRED_HTTPS_DONE, 200, "{\"names\":[]}") == CHATROOM_FREE);
  CHECK(wired_cstr_eq(chr_close_why, "nip05-unverified"));
}

/* The logged reason: bad JSON, no such name and another key apart. */
static int chr_n5_rank(int res, u16 status, const char* body) {
  chr_n5_room("alice@d1.example");
  chr_n5_result(res, status, body);
  return chatnip05_rank(&chr_n5, &chr_n5.ask[0]);
}

/* The hex compare is exact, as nip05d's (the room's key is lowercase), so
 * an uppercase key in nostr.json does not verify. */
static void test_chatroom_nip05_ranks(void) {
  static char ok[128], upper[128], other[128];
  static char up_pk[CHATROOM_HOST_LEN + 1];
  for (usz i = 0; i < CHATROOM_HOST_LEN; i++) {
    up_pk[i] = (char)(chrfx_pk1[i] >= 'a' ? chrfx_pk1[i] - 0x20 : chrfx_pk1[i]);
  }
  chr_n5_json(ok, sizeof ok, "alice", chrfx_pk1);
  chr_n5_json(upper, sizeof upper, "alice", up_pk);
  chr_n5_json(other, sizeof other, "bob", chrfx_pk1);
  CHECK(chr_n5_rank(WIRED_HTTPS_DONE, 200, ok) == 3);
  CHECK(chr_n5_rank(WIRED_HTTPS_DONE, 200, upper) == 2);
  CHECK(chr_n5_verdict(WIRED_HTTPS_DONE, 200, upper) == CHATROOM_FREE);
  CHECK(chr_n5_rank(WIRED_HTTPS_DONE, 200, other) == 1);
  CHECK(chr_n5_rank(WIRED_HTTPS_DONE, 200, "{\"names\":[]}") == 0);
  CHECK(chr_n5_rank(WIRED_HTTPS_DONE, 204, ok) == -1);
  CHECK(chr_n5_rank(WIRED_HTTPS_ERR, 200, ok) == -1);
  CHECK(wired_cstr_eq(chatnip05_whys[2 + 1], "mismatch"));
  CHECK(wired_cstr_eq(chatnip05_errs[WIRED_HTTPS_E_TIMEOUT], "timeout"));
  CHECK(wired_cstr_eq(chatnip05_errs[WIRED_HTTPS_E_STATUS], "status"));
}

/* A URL the client refuses (single-label domain) fails the room at the
 * first poll, with no I/O. */
static void test_chatroom_nip05_refused_url(void) {
  chr_n5_room("alice@localhost");
  CHECK(chr_n5.ask[0].queued);
  chatnip05_poll(&chr_n5, &chr_t.rooms, 1001);
  CHECK(chr_state(0) == CHATROOM_FREE && !chr_n5.ask[0].queued);
  CHECK(chr_n5.ask[0].req.err == WIRED_HTTPS_E_POLICY);
}

/* A silent UDP "name server" on 127.0.0.1 for chr_n5 (-1 if none). */
static i64 chr_n5_silent_ns(void) {
  static const u8 lo[4] = {127, 0, 0, 1};
  sockaddr        sa;
  u64             len = sizeof sa;
  i64             fd  = wired_udp_socket();
  wired_udp_addr(&sa, 0, lo);
  if (fd < 0 || wired_udp_bind(fd, &sa) < 0) {
    return -1;
  }
  syscall3(TEST_SYS_getsockname, fd, (i64)&sa, (i64)&len);
  chr_n5.opt.ns = (dnsstub_ns){.family = WIRED_AF_INET, .ip = {127, 0, 0, 1}};
  chr_n5.opt.ns.port = be_get_be16((const u8*)&sa.port_be);
  return fd;
}

/* A running lookup is aborted (its DNS socket closed) once its room stops
 * verifying; a pending one leaves the room verifying. */
static void test_chatroom_nip05_abort_on_end(void) {
  i64 fd;
  chr_n5_room("alice@d1.example");
  fd = chr_n5_silent_ns();
  CHECK(fd >= 0);
  chatnip05_poll(&chr_n5, &chr_t.rooms, 1001);
  CHECK(chr_state(0) == CHATROOM_VERIFYING && !chr_n5.ask[0].queued);
  CHECK(chr_n5.ask[0].req.dns.fd >= 0);
  chatnip05_poll(&chr_n5, &chr_t.rooms, 1002);
  CHECK(chr_state(0) == CHATROOM_VERIFYING && chr_n5.ask[0].req.dns.fd >= 0);
  chatgate_tick(&chr_t, 1000 + CHATROOM_VERIFY_MS, CHR_T + 3);
  CHECK(chr_state(0) == CHATROOM_FREE);
  chatnip05_poll(&chr_n5, &chr_t.rooms, 1000 + CHATROOM_VERIFY_MS);
  CHECK(chr_n5.ask[0].req.dns.fd == -1);
  CHECK(chr_n5.ask[0].req.res == WIRED_HTTPS_ERR);
  CHECK(chr_n5.ask[0].req.err == WIRED_HTTPS_E_NONE);
  wired_udp_close(fd);
}

/* A new ask on a slot whose lookup still runs (its room ended, the slot
 * was taken again before the next poll): the poll aborts the old lookup
 * before starting the new one, so the new DNS socket reuses the old,
 * lowest free, descriptor and the old one is not leaked. */
static void test_chatroom_nip05_reask_live_slot(void) {
  i64 fd, old;
  chr_n5_room("alice@d1.example");
  fd = chr_n5_silent_ns();
  CHECK(fd >= 0);
  chatnip05_poll(&chr_n5, &chr_t.rooms, 1001);
  old = chr_n5.ask[0].req.dns.fd;
  CHECK(old >= 0);
  chatroom_verdict(&chr_t.rooms, 0, chr_t.rooms.room[0].nonce, 0);
  chr_enter(CHR_S(1), chr_create(CHR_RB, chrfx_pk1, "alice@d1.example", 0));
  CHECK(chr_state(0) == CHATROOM_VERIFYING);
  CHECK(
      chr_n5.ask[0].queued && chr_n5.ask[0].nonce == chr_t.rooms.room[0].nonce);
  chatnip05_poll(&chr_n5, &chr_t.rooms, 1002);
  CHECK(!chr_n5.ask[0].queued && chr_n5.ask[0].req.dns.fd == old);
  CHECK(chr_state(0) == CHATROOM_VERIFYING);
  wired_https_abort(&chr_n5.ask[0].req);
  wired_udp_close(fd);
}

void test_chatnip05(void) {
  test_chatroom_nip05_chars();
  test_chatroom_nip05_verdicts();
  test_chatroom_nip05_refused_url();
  test_chatroom_nip05_abort_on_end();
  test_chatroom_nip05_reask_live_slot();
  test_chatroom_nip05_ranks();
}
