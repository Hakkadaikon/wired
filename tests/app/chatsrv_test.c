/* moqt_chat's srv and cli layers (examples/moqt_chat/server/srv/, cli/):
 * flag parsing and the lobby listener / publish-on-change state. */
#include "chat_fixture.h"

/* --public-url: one trailing '/' is dropped (in place); a path is refused
 * (the NIP-98 "u" is the URL plus the CONNECT :path). */
static void test_chatroom_public_url(void) {
  char u1[] = "https://h.example:4433/";
  char u2[] = "https://h.example:4433";
  char u3[] = "https://h.example/chat";
  char u4[] = "https://h.example/chat/";
  CHECK(
      chatcfg_public_url_ok(u1) && wired_cstr_eq(u1, "https://h.example:4433"));
  CHECK(
      chatcfg_public_url_ok(u2) && wired_cstr_eq(u2, "https://h.example:4433"));
  char u5[] = "https://h.example:4433?x=1";
  char u6[] = "https://h.example:4433#f";
  CHECK(!chatcfg_public_url_ok(u3) && !chatcfg_public_url_ok(u4));
  CHECK(!chatcfg_public_url_ok(u5) && !chatcfg_public_url_ok(u6));
}

/* --nip05-resolver / --nip05-e2e-pin parsing: a.b.c.d with a port
 * 1..65535; the pin is loopback (127/8) only. */
static void test_chatroom_port_parse(void) {
  static wired_https_opt o;
  u8                     ip[4] = {0};
  u16                    port  = 0;
  CHECK(chatcfg_port_of("4480") == 4480 && chatcfg_port_of("65535") == 65535);
  CHECK(chatcfg_port_of("65536") == 0 && chatcfg_port_of("") == 0);
  CHECK(chatcfg_port_of("12a") == 0 && chatcfg_port_of("99999999999") == 0);
  CHECK(chatcfg_ipv4_port("10.0.0.53:5353", ip, &port) && port == 5353);
  CHECK(ip[0] == 10 && ip[3] == 53);
  CHECK(!chatcfg_ipv4_port("127.0.0.1", ip, &port));
  CHECK(!chatcfg_ipv4_port("127.0.0.1:0", ip, &port));
  CHECK(!chatcfg_ipv4_port("127.0.0.1:x", ip, &port));
  CHECK(!chatcfg_ipv4_port("127.000.000.0001:1", ip, &port));
  CHECK(!chatcfg_ipv4_port("::1:53", ip, &port));
  CHECK(chatcfg_pin_ok("127.0.0.1:4443", &o) && o.pin_port == 4443);
  CHECK(o.pin_ip[0] == 127 && o.pin_ip[3] == 1);
  CHECK(chatcfg_pin_ok("127.9.9.9:1", &o));
  CHECK(!chatcfg_pin_ok("10.0.0.1:4443", &o));
  CHECK(!chatcfg_pin_ok("127.0.0.1", &o));
}

/* The "changed since last publish" state lives in the chatsrv, next to
 * the publisher. */
static chatsrv chr_srv;

static void test_chatlobby_changed_once(void) {
  chr_srv.lobby_sent = 0;
  CHECK(chatsrv_lobby_changed(&chr_srv, 0, 0) == 1);
  CHECK(chatsrv_lobby_changed(&chr_srv, 0, 0) == 0);
  CHECK(chatsrv_lobby_changed(&chr_srv, 1, 1) == 1);
  chr_srv.lobby_sent = 0;
  CHECK(chatsrv_lobby_changed(&chr_srv, 1, 1) == 1);
}

/* --lobby-port: absent is off; 1..65535 other than the main port. */
static void test_chatlobby_port_flag(void) {
  char*            argv[] = {"wired_server", "--lobby-port", "4434", 0, 0};
  char*            none[] = {"wired_server", 0, 0};
  wired_srvrun_opt run    = {0};
  u16              port   = 0;
  CHECK(!chatcfg_lobby_bad(0, &port, 4433));
  CHECK(chatcfg_lobby_bad("4433", &port, 4433));
  CHECK(chatcfg_lobby_bad("65536", &port, 4433));
  CHECK(chatcfg_lobby_bad("x", &port, 4433));
  chatsrv_lobby_setup(&run, chatcfg_lobby_port(1, none, 4433));
  CHECK(run.aux_port == 0 && run.aux_conns == 0);
  chatsrv_lobby_setup(&run, chatcfg_lobby_port(3, argv, 4433));
  CHECK(run.aux_port == 4434 && run.aux_conns == CHATLOBBY_CONNS);
}

/* chatcfg parses env past argv's NUL (initial-stack layout); the flag
 * wins over the env value. */
static void test_chatcfg_lobby_flag_over_env(void) {
  char* both[] = {
      "wired_server", "--lobby-port", "4434", 0, "WIRED_LOBBY_PORT=4435", 0};
  char* envonly[] = {"wired_server", 0, "WIRED_LOBBY_PORT=4435", 0};
  CHECK(chatcfg_lobby_port(3, both, 4433) == 4434);
  CHECK(chatcfg_lobby_port(1, envonly, 4433) == 4435);
}

/* --room-* durations: cli stores 0 for "absent or non-digits" (the
 * cliargs defval contract) and srv keeps chatroom_init's default for 0;
 * a given value is seconds -> ms and replaces the default. */
static void test_chatcfg_room_secs(void) {
  char* argv[] = {"wired_server", "--room-lifetime", "60", 0, 0};
  char* bad[]  = {"wired_server", "--room-lifetime", "x", 0, 0};
  char* none[] = {"wired_server", 0, 0};
  CHECK(chatcfg_room_secs(1, none, "--room-lifetime") == 0);
  CHECK(chatcfg_room_secs(3, argv, "--room-lifetime") == 60000);
  CHECK(chatcfg_room_secs(3, bad, "--room-lifetime") == 0);
  CHECK(chatsrv_rooms_ms(0, 1234) == 1234);
  CHECK(chatsrv_rooms_ms(5000, 1234) == 5000);
}

void test_chatsrv(void) {
  test_chatroom_port_parse();
  test_chatroom_public_url();
  test_chatlobby_changed_once();
  test_chatlobby_port_flag();
  test_chatcfg_lobby_flag_over_env();
  test_chatcfg_room_secs();
}
