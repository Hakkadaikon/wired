/* moqt_chat's --lobby-port (srv/chatsrv.h): the lobby listener, as the
 * SDK's aux listener with CHATROOM_LOBBY_CONNS connections.
 *
 *   --lobby-port <port>   env WIRED_LOBBY_PORT when absent (the flag wins);
 *                         no lobby when neither is set */

#include "moqt_chat/server/gate/chatlobby.h"
#include "moqt_chat/server/srv/chatsrv.h"

/* A set but malformed lobby port, or the main port again. */
static int chat_lobby_bad(const char* s, u16* port, u16 main_port) {
  return s && !(wired_cliargs_port(s, port) && *port != main_port);
}

void chat_lobby_flags(
    wired_srvrun_opt* run, u16 main_port, int argc, char** argv) {
  char        line[48];
  u16         port = 0;
  const char* s    = wired_cliargs_str(
      argc, argv, "--lobby-port",
      wired_envp_get(argc, argv, "WIRED_LOBBY_PORT"));
  if (chat_lobby_bad(s, &port, main_port)) {
    wired_die(
        "--lobby-port (or WIRED_LOBBY_PORT): expected 1-65535, other than "
        "--port\n");
  }
  if (!port) {
    return;
  }
  run->aux_port  = port;
  run->aux_conns = CHATROOM_LOBBY_CONNS;
  wired_snprintf(line, sizeof line, "moqt lobby: port %u\n", (u32)port);
  wired_log_str(line);
}
