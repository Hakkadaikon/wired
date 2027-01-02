/* moqt_chat's configuration: argv and the environment, parsed once by
 * chatcfg_parse (cli/chatcfg.c, chatcfg_lobby.c, chatcfg_nip05.c,
 * chatcfg_qmux.c, chatcfg_raw.c, chatcfg_rtc.c). The cli layer is the only
 * reader of argc/argv; it dies on bad input and every other layer takes the
 * typed values. Depends on the SDK only. */
#ifndef MOQT_CHAT_CFG_H
#define MOQT_CHAT_CFG_H

#include "wired.h"

/* Everything the server reads from flags and env. The string members
 * point into argv/environ (the writable initial stack), which outlive
 * the run; public_url points at cli's static buffer; goaway_uri points
 * at a static "" when neither the flag nor the env is set.
 * views: public_url=static, goaway_uri=caller, room_allow=caller,
 * allowed_origins=caller, qmux_ws_path=caller, qmux_proxy=caller */
typedef struct {
  wired_srvdriver_opt opt;         /* --port/--bind/--no-df (single-process) */
  wired_srvrun_obs    obs;         /* --qlog/--keylog/--cc/--cert/--key */
  u8                  san_ipv4[4]; /* --san-ipv4 */
  int                 have_san_ipv4;
  char*               public_url;      /* required; https origin, static */
  const char*         goaway_uri;      /* "" when unset */
  const char*         room_allow;      /* --room-allow, 0 when unset */
  const char*         allowed_origins; /* WIRED_ALLOWED_ORIGINS, 0 unset */
  u64 lifetime_ms, alone_ms, empty_ms; /* --room-*; 0 = chatroom_init's */
  u16 lobby_port;                      /* 0 = no lobby */
  u16 qmux_port;                       /* --qmux-port; 0 = no TCP side */
  const char* qmux_ws_path;            /* --qmux-ws-path; "/" when unset */
  int         qmux_h3;                 /* --qmux-h3; h3qx-02 on the TCP side */
  const char* qmux_proxy;              /* --qmux-proxy; 0 when unset */
  int         rtc;                     /* --webrtc */
  int         rtc_stun;                /* --webrtc-stun */
  int         rtc_loopback;            /* --webrtc-loopback */
  u8 rtc_ip[4];   /* --webrtc-ip, else --san-ipv4, else --bind; 0s: none */
  u8 rtc_ip6[16]; /* --webrtc-ip6; 0s: none */
  /* The canonical host:port raw-QUIC clients must name, from --public-url
   * in either spelling. Held by value. */
  wired_moquri_authority raw_authority;
  wired_https_opt        nip05; /* --nip05-*; srv adds the timeout and body */
} chatcfg;

/* argv and environ into *cfg; dies with a usage message on bad input.
 * The sub-parses the cli's files share are in cli/chatcfg_impl.h. */
void chatcfg_parse(int argc, char** argv, chatcfg* cfg);

#endif
