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

/* --- cli/chatcfg_qmux.c --- */
/* --qmux-port (or WIRED_QMUX_PORT): 0-65535, else dies; 0 when unset. */
u16 chatcfg_qmux_port(int argc, char** argv);
/* --qmux-ws-path (or WIRED_QMUX_WS_PATH): "/" when unset; dies unless
 * it starts with '/' and has no '?', '#' or space. */
const char* chatcfg_qmux_ws_path(int argc, char** argv);
/* Every --qmux-* flag into cfg; dies on a bad value and on an option
 * without a port. */
void chatcfg_qmux(int argc, char** argv, chatcfg* cfg);

/* --- cli/chatcfg_rtc.c --- */
/* --webrtc and the --webrtc-* flags into cfg; dies on a bad value and on what
 * chatcfg_rtc_error names. After chatcfg_qmux and the driver's flags. */
void chatcfg_rtc(int argc, char** argv, chatcfg* cfg);
/* Why cfg's --webrtc / --webrtc-stun cannot run as configured, or 0. */
const char* chatcfg_rtc_error(const chatcfg* cfg);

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
