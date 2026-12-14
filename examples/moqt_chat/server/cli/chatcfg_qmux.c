/* moqt_chat's QMux flags (cli/chatcfg.h): parsed here, applied as the
 * SDK's TCP side by srv (chatsrv_qmux_setup).
 *
 *   --qmux-port <port>     env WIRED_QMUX_PORT when absent (the flag wins);
 *                          0 or neither set: no TCP listener
 *   --qmux-ws-path <path>  env WIRED_QMUX_WS_PATH; "/" when unset; only
 *                          with a QMux port
 *   --qmux-h3              adds h3qx-02 (HTTP/3 over QMux) to the TCP
 *                          ALPN set; only with a QMux port */

#include "moqt_chat/server/cli/chatcfg_impl.h"

/* A set port that is neither "0" (off) nor 1-65535. */
static int chatcfg_qmux_bad(const char* s, u16* port) {
  return s && !wired_cstr_eq(s, "0") && !wired_cliargs_port(s, port);
}

/* No query, fragment or space: the SDK compares the path without its
 * query, so such a path could never match. */
static int chatcfg_qmux_path_clean(wired_span s) {
  return bytes_find(s, 0, '?') == s.n && bytes_find(s, 0, '#') == s.n &&
         bytes_find(s, 0, ' ') == s.n;
}

static int chatcfg_qmux_path_bad(const char* p) {
  return p[0] != '/' || !chatcfg_qmux_path_clean(wired_span_cstr(p));
}

u16 chatcfg_qmux_port(int argc, char** argv) {
  u16         port = 0;
  const char* s    = wired_cliargs_str(
      argc, argv, "--qmux-port", wired_envp_get(argc, argv, "WIRED_QMUX_PORT"));
  if (chatcfg_qmux_bad(s, &port)) {
    wired_die("--qmux-port (or WIRED_QMUX_PORT): expected 0-65535\n");
  }
  return port;
}

/* --qmux-ws-path, else WIRED_QMUX_WS_PATH; 0 when neither is set. */
static const char* chatcfg_qmux_ws_arg(int argc, char** argv) {
  return wired_cliargs_str(
      argc, argv, "--qmux-ws-path",
      wired_envp_get(argc, argv, "WIRED_QMUX_WS_PATH"));
}

/* A ws path given while the QMux port is off. */
static int chatcfg_qmux_orphan(const char* path, u16 port) {
  return path && !port;
}

const char* chatcfg_qmux_ws_path(int argc, char** argv) {
  const char* p = chatcfg_qmux_ws_arg(argc, argv);
  if (!p) {
    return "/";
  }
  if (chatcfg_qmux_path_bad(p)) {
    wired_die(
        "--qmux-ws-path (or WIRED_QMUX_WS_PATH): /path with no ?, # or "
        "space\n");
  }
  return p;
}

/* --qmux-h3 (draft-kazuho-httpbis-http3-over-qmux-00): flag only. */
static void chatcfg_qmux_h3(int argc, char** argv, chatcfg* cfg) {
  cfg->qmux_h3 = wired_cliargs_flag(argc, argv, "--qmux-h3");
  if (cfg->qmux_h3 && !cfg->qmux_port) {
    wired_die("--qmux-h3 needs --qmux-port\n");
  }
}

void chatcfg_qmux(int argc, char** argv, chatcfg* cfg) {
  cfg->qmux_port = chatcfg_qmux_port(argc, argv);
  chatcfg_qmux_h3(argc, argv, cfg);
  if (chatcfg_qmux_orphan(chatcfg_qmux_ws_arg(argc, argv), cfg->qmux_port)) {
    wired_die("--qmux-ws-path (or WIRED_QMUX_WS_PATH) needs --qmux-port\n");
  }
  cfg->qmux_ws_path = chatcfg_qmux_ws_path(argc, argv);
}
