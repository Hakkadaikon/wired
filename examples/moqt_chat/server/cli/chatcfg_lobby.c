/* moqt_chat's --lobby-port (cli/chatcfg.h): parsed here, applied as the
 * SDK's aux listener by srv (chatsrv_lobby_setup).
 *
 *   --lobby-port <port>   env WIRED_LOBBY_PORT when absent (the flag wins);
 *                         no lobby when neither is set */

#include "moqt_chat/server/cli/chatcfg_impl.h"

/* A set but malformed lobby port, or the main port again. */
static int chatcfg_lobby_bad(const char* s, u16* port, u16 main_port) {
  return s && !(wired_cliargs_port(s, port) && *port != main_port);
}

u16 chatcfg_lobby_port(int argc, char** argv, u16 main_port) {
  u16         port = 0;
  const char* s    = wired_cliargs_str(
      argc, argv, "--lobby-port",
      wired_envp_get(argc, argv, "WIRED_LOBBY_PORT"));
  if (chatcfg_lobby_bad(s, &port, main_port)) {
    wired_die(
        "--lobby-port (or WIRED_LOBBY_PORT): expected 1-65535, other than "
        "--port\n");
  }
  return port;
}
