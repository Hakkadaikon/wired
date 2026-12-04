/* moqt_chat's one-pass flag/env parse (cli/chatcfg.h). Flag values and
 * die messages are the server's contract (server.md); the lobby and
 * NIP-05 flags are parsed by cli/chatcfg_lobby.c and cli/chatcfg_nip05.c. */

#include "moqt_chat/server/cli/chatcfg_impl.h"

/* --cc cubic|bbr|newreno: parsed into WIRED_CC_ALGO_* for
 * wired_srvrun_obs.cc_algo; any other name is a usage error. */
static int chatcfg_cc_algo(const char* name) {
  static const struct {
    const char* name;
    int         algo;
  } table[] = {
      {"cubic", WIRED_CC_ALGO_CUBIC},
      {"bbr", WIRED_CC_ALGO_BBR},
      {"newreno", WIRED_CC_ALGO_NEWRENO}};
  for (usz i = 0; i < sizeof table / sizeof table[0]; i++) {
    if (wired_cstr_eq(name, table[i].name)) {
      return table[i].algo;
    }
  }
  wired_die("--cc: expected cubic, bbr or newreno\n");
  return 0;
}

/* --qlog/--keylog observers, the --cc algorithm and the --cert/--key
 * (or WIRED_CERT/WIRED_KEY) PEM paths srv reloads on SIGHUP. */
static void chatcfg_obs(int argc, char** argv, wired_srvrun_obs* obs) {
  *obs = (wired_srvrun_obs){
      wired_cliargs_str(argc, argv, "--qlog", 0),
      wired_cliargs_str(argc, argv, "--keylog", 0),
      wired_cliargs_str(
          argc, argv, "--cert", wired_envp_get(argc, argv, "WIRED_CERT")),
      wired_cliargs_str(
          argc, argv, "--key", wired_envp_get(argc, argv, "WIRED_KEY")),
      chatcfg_cc_algo(wired_cliargs_str(argc, argv, "--cc", "cubic"))};
}

static void chatcfg_san(int argc, char** argv, chatcfg* cfg) {
  const char* ip_str = wired_cliargs_str(argc, argv, "--san-ipv4", 0);
  cfg->have_san_ipv4 = ip_str != 0;
  if (ip_str && !wired_cliargs_ipv4(ip_str, cfg->san_ipv4)) {
    wired_die("--san-ipv4: expected dotted-quad a.b.c.d\n");
  }
}

static usz chatcfg_url_slashes(wired_span s) {
  usz n = 0;
  for (usz i = 0; i < s.n; i++) {
    n += s.p[i] == '/';
  }
  return n;
}

static int chatcfg_url_clean(wired_span s) {
  return chatcfg_url_slashes(s) == 2 && bytes_find(s, 0, '?') == s.n &&
         bytes_find(s, 0, '#') == s.n;
}

/* --public-url as scheme://authority: one trailing '/' is dropped in
 * place (the CONNECT :path brings its own); 0 when a path, query or
 * fragment is left. */
static int chatcfg_public_url_ok(char* url) {
  usz n = wired_cstr_len(url);
  if (n && url[n - 1] == '/') {
    url[n - 1] = 0;
  }
  return chatcfg_url_clean(wired_span_cstr(url));
}

/* --public-url, else WIRED_PUBLIC_URL. Both point into the writable
 * initial stack (argv/environ, C11 5.1.2.2.1p2): chatcfg_public_url_ok
 * trims its trailing '/' in place. */
static char* chatcfg_public_url(int argc, char** argv) {
  char* url = (char*)wired_cliargs_str(
      argc, argv, "--public-url",
      wired_envp_get(argc, argv, "WIRED_PUBLIC_URL"));
  if (!url) {
    wired_die(
        "--public-url (or WIRED_PUBLIC_URL) https://host:port is required "
        "(NIP-98 u)\n");
  }
  if (!chatcfg_public_url_ok(url)) {
    wired_die("--public-url: scheme://host[:port] only, no path\n");
  }
  return url;
}

/* The flag's value as i64, -1 when it is not a positive number. The
 * 16-digit cap (317M years) keeps cli_parse_u64 far from i64 overflow
 * and the *1000 below within u64, so no overflow path is reachable. */
static i64 chatcfg_secs_of(
    int argc, char** argv, const char* fl, const char* s) {
  if (wired_cstr_nlen(s, 17) > 16) {
    return -1;
  }
  return wired_cliargs_int(argc, argv, fl, -1);
}

/* A duration flag in seconds, as milliseconds; 0 when the flag is
 * absent: chatroom_init's default stays. A present value that is not a
 * positive number of seconds ("0", non-digits, overflow) dies:
 * wired_cliargs_int alone cannot tell those from an absent flag, so
 * presence is checked first. */
static u64 chatcfg_room_secs(int argc, char** argv, const char* flag) {
  const char* s = wired_cliargs_str(argc, argv, flag, 0);
  i64         v;
  if (!s) {
    return 0;
  }
  v = chatcfg_secs_of(argc, argv, flag, s);
  if (v <= 0) {
    wired_die("--room-*: expected a positive number of seconds\n");
  }
  return (u64)v * 1000;
}

static void chatcfg_rooms(int argc, char** argv, chatcfg* cfg) {
  cfg->lifetime_ms = chatcfg_room_secs(argc, argv, "--room-lifetime");
  cfg->alone_ms    = chatcfg_room_secs(argc, argv, "--room-alone-timeout");
  cfg->empty_ms    = chatcfg_room_secs(argc, argv, "--room-empty-grace");
  cfg->room_allow  = wired_cliargs_str(argc, argv, "--room-allow", 0);
}

static void chatcfg_goaway(int argc, char** argv, chatcfg* cfg) {
  cfg->goaway_uri = wired_cliargs_str(
      argc, argv, "--goaway-uri",
      wired_envp_get(argc, argv, "WIRED_GOAWAY_URI"));
  if (!cfg->goaway_uri) {
    cfg->goaway_uri = "";
  }
}

static void chatcfg_driver(int argc, char** argv, wired_srvdriver_opt* opt) {
  if (!wired_srvdriver_parse(argc, argv, opt)) {
    wired_die(
        "bad --port/--bind/--no-df or WIRED_PORT/WIRED_BIND/WIRED_NO_DF "
        "value (moqt_chat is single-process only: do not pass "
        "--workers/--cores/--ifindex)\n");
  }
}

void chatcfg_parse(int argc, char** argv, chatcfg* cfg) {
  *cfg = (chatcfg){0};
  chatcfg_obs(argc, argv, &cfg->obs);
  chatcfg_san(argc, argv, cfg);
  chatcfg_goaway(argc, argv, cfg);
  cfg->public_url = chatcfg_public_url(argc, argv);
  chatcfg_rooms(argc, argv, cfg);
  chatcfg_nip05_parse(argc, argv, &cfg->nip05);
  chatcfg_driver(argc, argv, &cfg->opt);
  cfg->lobby_port      = chatcfg_lobby_port(argc, argv, cfg->opt.port);
  cfg->allowed_origins = wired_envp_get(argc, argv, "WIRED_ALLOWED_ORIGINS");
}
