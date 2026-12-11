/* moqt_chat's cli layer, between its own files: the sub-parses
 * chatcfg_parse composes. Included only by the cli's own .c files (and
 * the tests) -- the public surface is cli/chatcfg.h. */
#ifndef MOQT_CHAT_CFG_IMPL_H
#define MOQT_CHAT_CFG_IMPL_H

#include "moqt_chat/server/cli/chatcfg.h"

/* --- cli/chatcfg_lobby.c --- */
/* --lobby-port (or WIRED_LOBBY_PORT; the flag wins): 1-65535 other than
 * main_port, else dies; 0 when neither is set. */
u16 chatcfg_lobby_port(int argc, char** argv, u16 main_port);

/* --- cli/chatcfg_raw.c --- */
/* cfg->public_url (normalized) into cfg->raw_authority, logged once as
 * "raw QUIC authority: <host:port>"; dies when it has none. */
void chatcfg_raw_parse(chatcfg* cfg);

/* --- cli/chatcfg_nip05.c --- */
/* --nip05-ca, --nip05-resolver and --nip05-e2e-pin into o's trust, ns
 * and pin (the trust store is static storage in cli/chatcfg_nip05.c);
 * dies on a bad flag, no trust anchor or no name server. */
void chatcfg_nip05_parse(int argc, char** argv, wired_https_opt* o);

#endif
