/* moqt_chat's srv and cli layers (examples/moqt_chat/server/srv/, cli/):
 * flag parsing, the lobby listener / publish-on-change state, the raw-QUIC
 * wiring and the live layer's stream prefix. */
#include "chat_fixture.h"
#include "test_capture.h"

/* --public-url: one trailing '/' is dropped (in place); a path is refused
 * (the NIP-98 "u" is the URL plus the CONNECT :path). */
static void test_chatcfg_public_url(void) {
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

/* in through chatcfg_public_url_norm into a WIRED_MOQURI_CAP buffer;
 * 1 when it is accepted and comes out as want. */
static int chr_url_norm(const char* in, const char* want) {
  static char out[WIRED_MOQURI_CAP];
  return chatcfg_public_url_norm(wired_span_cstr(in), out, sizeof out) &&
         wired_cstr_eq(out, want);
}

static int chr_url_refused(const char* in) {
  char out[WIRED_MOQURI_CAP];
  return !chatcfg_public_url_norm(wired_span_cstr(in), out, sizeof out);
}

/* --public-url moqt://: canonicalized and mapped to its https origin
 * (":443" elided); a path, query, fragment or userinfo is refused. An
 * https value keeps its rules. */
static void test_chatcfg_public_url_moqt(void) {
  char small[8];
  CHECK(chr_url_norm("moqt://Hub.Example:4433", "https://hub.example:4433"));
  CHECK(chr_url_norm("MOQT://hub.example", "https://hub.example"));
  CHECK(chr_url_refused("moqt://hub.example/x"));
  CHECK(chr_url_refused("moqt://hub.example?q"));
  CHECK(chr_url_refused("moqt://user@hub") && chr_url_refused("moqt://hub#x"));
  CHECK(chr_url_norm("https://h.example:4433/", "https://h.example:4433"));
  CHECK(chr_url_refused("https://h.example/chat") && chr_url_refused("x"));
  CHECK(!chatcfg_public_url_norm(wired_span_cstr("moqt://h"), small, 8));
  CHECK(!chatcfg_public_url_norm(wired_span_cstr("https://h"), small, 9));
  CHECK(chr_url_refused(""));
}

static void chr_norm_log(void* in) {
  char out[WIRED_MOQURI_CAP];
  chatcfg_public_url_norm(wired_span_cstr(in), out, sizeof out);
}

/* A moqt:// --public-url logs its canonical (":443"-explicit,
 * comparison) form at startup; an https value logs nothing. */
static void test_chatcfg_public_url_moqt_log(void) {
  char log[96];
  capture_stderr(chr_norm_log, "moqt://Hub.Example", log, sizeof log);
  CHECK(wired_cstr_eq(log, "public moqt URI: moqt://hub.example:443\n"));
  capture_stderr(chr_norm_log, "https://hub.example", log, sizeof log);
  CHECK(log[0] == 0);
}

/* The flag's value lands normalized in cli's static buffer. */
static void test_chatcfg_public_url_flag(void) {
  char* argv[] = {"wired_server", "--public-url", "moqt://hub.example", 0, 0};
  CHECK(wired_cstr_eq(chatcfg_public_url(3, argv), "https://hub.example"));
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

/* --room-* durations: cli stores 0 for an absent flag and srv keeps
 * chatroom_init's default for 0; a given value is seconds -> ms and
 * replaces the default. A present non-positive value ("0", non-digits,
 * overflow) dies -- not unit-testable, smoke-tested on the binary. */
static void test_chatcfg_room_secs(void) {
  char* argv[] = {"wired_server", "--room-lifetime", "60", 0, 0};
  char* none[] = {"wired_server", 0, 0};
  CHECK(chatcfg_room_secs(1, none, "--room-lifetime") == 0);
  CHECK(chatcfg_room_secs(3, argv, "--room-lifetime") == 60000);
  CHECK(chatsrv_rooms_ms(0, 1234) == 1234);
  CHECK(chatsrv_rooms_ms(5000, 1234) == 5000);
}

/* 1 when the NUL-terminated hay contains needle. */
static int chr_has(const char* hay, const char* needle) {
  usz n = wired_cstr_len(needle);
  for (usz i = 0; i + n <= wired_cstr_len(hay); i++) {
    if (chr_same(hay + i, needle, n)) {
      return 1;
    }
  }
  return 0;
}

/* `wired_server --public-url <url>` into chr_cfg: chatcfg_parse's two
 * --public-url steps alone (the whole parse also reads the host's CA
 * bundle and resolv.conf for the NIP-05 flags). */
static chatcfg chr_cfg;
static char    chr_cfg_log[512];

static void chr_cfg_parse(void* url) {
  char* argv[]       = {"wired_server", "--public-url", url, 0, 0};
  chr_cfg            = (chatcfg){0};
  chr_cfg.goaway_uri = "";
  chr_cfg.public_url = chatcfg_public_url(3, argv);
  chatcfg_raw_parse(&chr_cfg);
}

/* 1 when --public-url url gives the raw-QUIC authority want. */
static int chr_cfg_authority(const char* url, const char* want) {
  const wired_moquri_authority* a = &chr_cfg.raw_authority;
  capture_stderr(chr_cfg_parse, (void*)url, chr_cfg_log, sizeof chr_cfg_log);
  return bytes_span_eq(wired_span_of(a->canon, a->n), wired_span_cstr(want));
}

/* --public-url in either spelling gives the canonical host:port raw-QUIC
 * clients must name (the default port explicit, the host lowercased, a
 * trailing dot dropped). */
static void test_chatcfg_raw_authority(void) {
  CHECK(chr_cfg_authority("https://hub.example:4433", "hub.example:4433"));
  CHECK(chr_cfg_authority("https://hub.example", "hub.example:443"));
  CHECK(chr_cfg_authority("moqt://Hub.Example", "hub.example:443"));
  CHECK(chr_cfg_authority("moqt://hub.example.:4433", "hub.example:4433"));
  CHECK(chr_cfg_authority("https://[::1]:4433", "[::1]:4433"));
}

static int chr_cfg_accepts(const char* authority) {
  return wired_moquri_accept_authority(
      &chr_cfg.raw_authority, wired_span_cstr(authority));
}

/* The parsed authority is what the SETUP's AUTHORITY is compared with:
 * spellings of the same host:port pass, anything else does not. */
static void test_chatcfg_raw_authority_accepts(void) {
  CHECK(chr_cfg_authority("https://hub.example:4433", "hub.example:4433"));
  CHECK(chr_cfg_accepts("HUB.example:4433"));
  CHECK(chr_cfg_accepts("hub.example.:4433"));
  CHECK(!chr_cfg_accepts("hub.example"));
  CHECK(!chr_cfg_accepts("other.example:4433"));
  CHECK(!chr_cfg_accepts("user@hub.example:4433"));
  CHECK(!chr_cfg_accepts(""));
}

/* The authority is logged at startup: an operator whose --public-url port
 * is not the port clients dial sees why every raw client is refused. */
static void test_chatcfg_raw_authority_log(void) {
  CHECK(chr_cfg_authority("https://hub.example:4433", "hub.example:4433"));
  CHECK(wired_cstr_eq(chr_cfg_log, "raw QUIC authority: hub.example:4433\n"));
  CHECK(chr_cfg_authority("moqt://hub.example:4433", "hub.example:4433"));
  CHECK(chr_has(chr_cfg_log, "\nraw QUIC authority: hub.example:4433\n"));
}

/* chatsrv_init / chatsrv_callbacks: the hub compares a raw SETUP's
 * AUTHORITY with the server's own copy and leaves PATH to the admission
 * hook; the run reports raw sessions to the chatsrv and offers the hub's
 * protocol list as the raw ALPNs. */
static void test_chatsrv_raw_wiring(void) {
  static wired_srvrun_opt run;
  chatsrv*                v = &chr_srv;
  CHECK(chr_cfg_authority("https://hub.example:4433", "hub.example:4433"));
  chatsrv_init(v, &chr_cfg);
  chatsrv_callbacks(v, &run);
  CHECK(v->hub.raw_policy.accept_authority == wired_moquri_accept_authority);
  CHECK(v->hub.raw_policy.ctx == &v->raw_authority);
  CHECK(v->hub.raw_policy.accept_path == 0);
  CHECK(chr_same(v->raw_authority.canon, "hub.example:4433", 16));
  CHECK(v->raw_authority.n == 16);
  CHECK(run.raw_on_session == chatsrv_on_session_raw);
  CHECK(run.raw_session_ctx == v);
  CHECK(chatsrv_raw_alpns(v) == v->wt_protocols);
  CHECK(run.datagram_first == 1); /* voice DATAGRAMs before video */
  CHECK(chr_has(v->wt_protocols, "moqt-22"));
  CHECK(v->hub.admit == chatadmit_session);
}

/* chr_srv initialised from `--public-url https://hub.example:4433`, its
 * session counters zeroed. */
static chatsrv* chr_srv_fresh(void) {
  static wired_srvrun_opt run;
  chatsrv*                v = &chr_srv;
  CHECK(chr_cfg_authority("https://hub.example:4433", "hub.example:4433"));
  chatsrv_init(v, &chr_cfg);
  chatsrv_callbacks(v, &run);
  v->sessions_live = v->sessions_closed = 0;
  return v;
}

/* A confirmed raw-QUIC srvrun connection, not yet stepped, whose session
 * open and close go to v as in the real run. */
static srvrun_conn* chr_srv_raw(chatsrv* v) {
  srvrun_conn* c                = srr_fixture(SALPN_RAW);
  g_srvrun_env.raw_on_session   = chatsrv_on_session_raw;
  g_srvrun_env.raw_session_ctx  = v;
  g_sl_cfg.wt_on_session_close  = chatsrv_on_session_close;
  g_sl_cfg.wt_session_close_ctx = v;
  return c;
}

/* A raw-QUIC connection that arrived on --lobby-port is refused when its
 * session opens: no pending record, counted invalid-path, closed with
 * 0x8 (an application CONNECTION_CLOSE, RFC 9000 19.19). */
static void test_chatsrv_raw_lobby_port_refused(void) {
  chatsrv*     v = chr_srv_fresh();
  srvrun_conn* c = chr_srv_raw(v);
  c->aux         = 1;
  srr_ping(c);
  CHECK(chatpend_kind_of(&v->gate, &c->wt) == CHATPEND_NONE);
  CHECK(v->gate.rooms.refused[CHATROOM_R_INVALID_PATH] == 1);
  srr_ping(c);
  CHECK(c->closing == 1 && c->close_pln >= 2);
  CHECK(c->close_pl[0] == 0x1d && c->close_pl[1] == 0x08);
}

/* The WebTransport sibling: a room path on --lobby-port is no lobby
 * session and no room session. */
static void test_chatsrv_wt_lobby_port_refused(void) {
  struct lp_fix f;
  u8            obuf[1024];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  chatsrv*      v  = chr_srv_fresh();
  srvrun_conn*  c  = sr_wtsend_fixture(&f, &ob);
  c->aux           = 1;
  chatsrv_on_session(
      v, &c->wt, wired_span_cstr(chrfx_path_a1), wired_span_of(0, 0));
  CHECK(chatpend_kind_of(&v->gate, &c->wt) == CHATPEND_NONE);
  CHECK(v->gate.rooms.refused[CHATROOM_R_NO_SUCH_ROOM] == 1);
  c->aux = 0;
  chatsrv_on_session(
      v, &c->wt, wired_span_cstr(chrfx_path_a1), wired_span_of(0, 0));
  CHECK(chatpend_kind_of(&v->gate, &c->wt) == CHATPEND_ROOM);
  chatsrv_on_session_close(v, &c->wt);
}

/* A raw-QUIC session that closes before its SETUP reaches the same close
 * hook as a WebTransport one (srvrun reports both through
 * wt_on_session_close), so its pending record is dropped: a later session
 * at the same address cannot inherit it. The close is the peer's
 * CONNECTION_CLOSE, stepped through srvrun. */
static void test_chatsrv_raw_close_drops_pending(void) {
  static const u8  why[] = "bye";
  chatsrv*         v     = chr_srv_fresh();
  srvrun_conn*     c     = chr_srv_raw(v);
  conn_close_frame cc    = {1, 0, 0, 3, why};
  u8               pl[32], spkt[256];
  usz              pln = frame_put_conn_close(pl, sizeof pl, &cc);
  usz              slen;
  srr_ping(c);
  CHECK(chatpend_kind_of(&v->gate, &c->wt) == CHATPEND_RAW);
  CHECK(v->sessions_live == 1);
  slen = client_seal_onertt_pn(&g_sl_f, g_sl_pn++, pl, pln, spkt, sizeof spkt);
  srvrun_step_and_reap(&g_sl_ctx, 0, wired_mspan_of(spkt, slen));
  CHECK(c->up == 0);
  CHECK(chatpend_of(&v->gate, &c->wt) == 0);
  CHECK(v->sessions_live == 0 && v->sessions_closed == 1);
}

/* A raw-QUIC uni stream starts with the hub's bytes (draft-ietf-moq-
 * transport-22 6.3); a WebTransport one with the stream signal
 * (draft-ietf-webtrans-http3-15 4.2). */
static void test_chatlive_prefix(void) {
  u8  buf[CHATLIVE_SIG_MAX], ref[CHATLIVE_SIG_MAX];
  usz n = 7;
  usz r = wired_wtwire_signal_put(ref, sizeof ref, 0, 0);
  bytes_memset(buf, 0xAA, sizeof buf);
  CHECK(chatlive_prefix(1, 0, buf, sizeof buf, &n) == 1 && n == 0);
  CHECK(buf[0] == 0xAA && buf[sizeof buf - 1] == 0xAA);
  CHECK(chatlive_prefix(0, 0, buf, sizeof buf, &n) == 1);
  CHECK(r > 0 && n == r && chr_same(buf, ref, r));
  CHECK(chatlive_prefix(0, 0, buf, 0, &n) == 0);
}

/* One live fragment (head 10 11, body 20) through chatlive_send_uni2;
 * 1 when the ring slot it armed for s starts with want[0..n). */
static int chr_stage_is(wired_wt_session* s, const u8* want, usz n) {
  static const u8         head[] = {0x10, 0x11}, body[] = {0x20};
  const chatlive_session* ls;
  CHECK(
      chatlive_send_uni2(s, wired_span_of(head, 2), wired_span_of(body, 1)) >=
      0);
  ls = chatlive_find(s);
  return ls && ls->ring[0].used && chr_same(ls->ring[0].buf, want, n);
}

/* On a live raw-QUIC session the staged stream is the hub's bytes alone. */
static void test_chatlive_stage_raw_has_no_signal(void) {
  static const u8 want[] = {0x10, 0x11, 0x20};
  srvrun_conn*    c      = srr_raw_live();
  CHECK(chr_stage_is(&c->wt, want, sizeof want));
  chatlive_release(&c->wt);
}

/* On a WebTransport session the signal carrying its CONNECT stream id
 * comes first. */
static void test_chatlive_stage_wt_has_signal(void) {
  struct lp_fix f;
  u8            obuf[1024];
  u8            want[CHATLIVE_SIG_MAX + 3];
  wired_obuf    ob = obuf_of(obuf, sizeof obuf);
  srvrun_conn*  c  = sr_wtsend_fixture(&f, &ob);
  usz           n  = wired_wtwire_signal_put(
      want, CHATLIVE_SIG_MAX, 0, c->wt.connect_stream_id);
  CHECK(n > 0);
  want[n]     = 0x10;
  want[n + 1] = 0x11;
  want[n + 2] = 0x20;
  CHECK(chr_stage_is(&c->wt, want, n + 3));
  chatlive_release(&c->wt);
}

/* --qmux-port: absent (or 0) is off, so no TCP side opens; srv leaves
 * every qmux member of the run at zero. */
static void test_chatcfg_qmux_off_by_default(void) {
  static wired_srvrun_opt run;
  char*                   none[] = {"wired_server", 0, 0};
  char*                   zero[] = {"wired_server", "--qmux-port", "0", 0, 0};
  chatcfg                 cfg    = {0};
  CHECK(chatcfg_qmux_port(1, none) == 0);
  CHECK(chatcfg_qmux_port(3, zero) == 0);
  chatcfg_qmux(1, none, &cfg);
  chatsrv_qmux_setup(&chr_srv, &run, &cfg);
  CHECK(run.qmux_port == 0 && run.qmux_alpns == 0 && run.qmux_ws_path == 0);
}

/* --qmux-port N (or WIRED_QMUX_PORT; the flag wins); a malformed value
 * is refused. */
static void test_chatcfg_qmux_port_set(void) {
  char* argv[] = {
      "wired_server", "--qmux-port", "4443", 0, "WIRED_QMUX_PORT=4444", 0};
  char* envonly[] = {"wired_server", 0, "WIRED_QMUX_PORT=4444", 0};
  u16   port      = 0;
  CHECK(chatcfg_qmux_port(3, argv) == 4443);
  CHECK(chatcfg_qmux_port(1, envonly) == 4444);
  CHECK(!chatcfg_qmux_bad(0, &port) && !chatcfg_qmux_bad("0", &port));
  CHECK(chatcfg_qmux_bad("65536", &port) && chatcfg_qmux_bad("x", &port));
}

/* --qmux-ws-path P (or WIRED_QMUX_WS_PATH): "/" when unset. */
static void test_chatcfg_qmux_ws_path(void) {
  char* none[] = {"wired_server", 0, 0};
  char* argv[] = {"wired_server", "--qmux-ws-path", "/moq", 0, 0};
  char* env[]  = {"wired_server", 0, "WIRED_QMUX_WS_PATH=/ws", 0};
  CHECK(wired_cstr_eq(chatcfg_qmux_ws_path(1, none), "/"));
  CHECK(wired_cstr_eq(chatcfg_qmux_ws_path(3, argv), "/moq"));
  CHECK(wired_cstr_eq(chatcfg_qmux_ws_path(1, env), "/ws"));
  CHECK(!chatcfg_qmux_path_bad("/") && chatcfg_qmux_path_bad("moq"));
  CHECK(!chatcfg_qmux_path_bad("/moq/ws"));
  CHECK(chatcfg_qmux_path_bad("/moq?x=1") && chatcfg_qmux_path_bad("/moq#f"));
  CHECK(chatcfg_qmux_path_bad("/m oq"));
}

/* A ws path (flag or env) without a QMux port is a usage error. */
static void test_chatcfg_qmux_ws_path_needs_port(void) {
  char* flag[] = {"wired_server", "--qmux-ws-path", "/moq", 0, 0};
  char* env[]  = {"wired_server", 0, "WIRED_QMUX_WS_PATH=/ws", 0};
  char* none[] = {"wired_server", 0, 0};
  CHECK(chatcfg_qmux_orphan(chatcfg_qmux_ws_arg(3, flag), 0));
  CHECK(chatcfg_qmux_orphan(chatcfg_qmux_ws_arg(1, env), 0));
  CHECK(!chatcfg_qmux_orphan(chatcfg_qmux_ws_arg(3, flag), 4443));
  CHECK(!chatcfg_qmux_orphan(chatcfg_qmux_ws_arg(1, none), 0));
}

/* --qmux-proxy L (or WIRED_QMUX_PROXY): off when unset, handed to the run as
 * it is. */
static void test_chatcfg_qmux_proxy(void) {
  static wired_srvrun_opt run;
  char* none[] = {"wired_server", "--qmux-port", "4443", 0, 0};
  char* flag[] = {
      "wired_server",
      "--qmux-port",
      "4443",
      "--qmux-proxy",
      "fdaa::/16,10.0.0.1",
      0,
      0};
  char*   env[] = {"wired_server",
                   "--qmux-port",
                   "4443",
                   0,
                   "WIRED_QMUX_PROXY=10.0.0.0/8",
                   0};
  chatcfg cfg   = {0};
  chatcfg_qmux(3, none, &cfg);
  chatsrv_qmux_setup(&chr_srv, &run, &cfg);
  CHECK(run.qmux_proxy == 0);
  chatcfg_qmux(5, flag, &cfg);
  chatsrv_qmux_setup(&chr_srv, &run, &cfg);
  CHECK(wired_cstr_eq(run.qmux_proxy, "fdaa::/16,10.0.0.1"));
  chatcfg_qmux(3, env, &cfg);
  CHECK(wired_cstr_eq(cfg.qmux_proxy, "10.0.0.0/8"));
  CHECK(!chatcfg_qmux_proxy_bad(0) && !chatcfg_qmux_proxy_bad("::/0"));
  CHECK(chatcfg_qmux_proxy_bad("") && chatcfg_qmux_proxy_bad("fly"));
}

/* With a port, the run gets it, the MoQT-over-QMux ALPN list (the
 * moqver string, in chatsrv storage that outlives the run) and the
 * WebSocket path. */
static void test_chatsrv_qmux_alpns(void) {
  static wired_srvrun_opt run;
  char                    want[64];
  chatcfg                 cfg = {.qmux_port = 4443, .qmux_ws_path = "/moq"};
  CHECK(wired_moqt_qx_alpns(want, sizeof want) > 0);
  chatsrv_qmux_setup(&chr_srv, &run, &cfg);
  CHECK(run.qmux_port == 4443);
  CHECK(run.qmux_alpns == chr_srv.qmux_alpns);
  CHECK(wired_cstr_eq(run.qmux_alpns, want));
  CHECK(wired_cstr_eq(run.qmux_ws_path, "/moq"));
}

/* --goaway-uri passes through verbatim: a wss:// URI (move browsers to
 * QMux) reaches the GOAWAY state unchanged. */
static void test_chatsrv_goaway_wss_uri_passthrough(void) {
  char* argv[] = {"wired_server", "--goaway-uri", "wss://h2.example/moq", 0, 0};
  chatcfg cfg  = {0};
  chatcfg_goaway(3, argv, &cfg);
  CHECK(wired_cstr_eq(cfg.goaway_uri, "wss://h2.example/moq"));
  chatsrv_goaway_init(&chr_srv, cfg.goaway_uri);
  CHECK(wired_cstr_eq(chr_srv.goaway_uri, "wss://h2.example/moq"));
  chatsrv_goaway_init(&chr_srv, "");
}

void test_chatsrv(void) {
  test_chatroom_port_parse();
  test_chatcfg_public_url();
  test_chatcfg_public_url_moqt();
  test_chatcfg_public_url_moqt_log();
  test_chatcfg_public_url_flag();
  test_chatlobby_changed_once();
  test_chatlobby_port_flag();
  test_chatcfg_lobby_flag_over_env();
  test_chatcfg_room_secs();
  test_chatcfg_raw_authority();
  test_chatcfg_raw_authority_accepts();
  test_chatcfg_raw_authority_log();
  test_chatsrv_raw_wiring();
  test_chatsrv_raw_close_drops_pending();
  test_chatsrv_raw_lobby_port_refused();
  test_chatsrv_wt_lobby_port_refused();
  test_chatlive_prefix();
  test_chatlive_stage_raw_has_no_signal();
  test_chatlive_stage_wt_has_signal();
  test_chatcfg_qmux_off_by_default();
  test_chatcfg_qmux_port_set();
  test_chatcfg_qmux_ws_path();
  test_chatcfg_qmux_ws_path_needs_port();
  test_chatcfg_qmux_proxy();
  test_chatsrv_qmux_alpns();
  test_chatsrv_goaway_wss_uri_passthrough();
}
