/* moqt_chat's configuration: argv and the environment, parsed once by
 * chatcfg_parse (cli/chatcfg.c, chatcfg_lobby.c, chatcfg_nip05.c). The
 * cli layer is the only reader of argc/argv; it dies on bad input and
 * every other layer takes the typed values. Depends on the SDK only. */
#ifndef MOQT_CHAT_CFG_H
#define MOQT_CHAT_CFG_H

#include "wired.h"

/* Everything the server reads from flags and env. The string members
 * point into argv/environ (the writable initial stack), which outlive
 * the run; goaway_uri points at a static "" when neither the flag nor
 * the env is set.
 * views: public_url=caller, goaway_uri=caller, room_allow=caller,
 * allowed_origins=caller */
typedef struct {
  wired_srvdriver_opt opt;         /* --port/--bind/--no-df (single-process) */
  wired_srvrun_obs    obs;         /* --qlog/--keylog/--cc/--cert/--key */
  u8                  san_ipv4[4]; /* --san-ipv4 */
  int                 have_san_ipv4;
  char*               public_url;      /* required; trimmed in place */
  const char*         goaway_uri;      /* "" when unset */
  const char*         room_allow;      /* --room-allow, 0 when unset */
  const char*         allowed_origins; /* WIRED_ALLOWED_ORIGINS, 0 unset */
  u64 lifetime_ms, alone_ms, empty_ms; /* --room-*; 0 = chatroom_init's */
  u16 lobby_port;                      /* 0 = no lobby */
  wired_https_opt nip05; /* --nip05-*; srv adds the timeout and body */
} chatcfg;

/* argv and environ into *cfg; dies with a usage message on bad input. */
void chatcfg_parse(int argc, char** argv, chatcfg* cfg);

/* --public-url as scheme://authority: one trailing '/' is dropped in
 * place (the CONNECT :path brings its own); 0 when a path, query or
 * fragment is left. */
int chatcfg_public_url_ok(char* url);

/* --lobby-port (or WIRED_LOBBY_PORT; the flag wins): 1-65535 other than
 * main_port, else dies; 0 when neither is set. */
u16 chatcfg_lobby_port(int argc, char** argv, u16 main_port);

/* --nip05-ca, --nip05-resolver and --nip05-e2e-pin into o's trust, ns
 * and pin (the trust store is static storage in cli/chatcfg_nip05.c);
 * dies on a bad flag, no trust anchor or no name server. */
void chatcfg_nip05_parse(int argc, char** argv, wired_https_opt* o);

#endif
