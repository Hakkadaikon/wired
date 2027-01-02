/* moqt_chat's WebRTC flags (cli/chatcfg.h): parsed here, applied by srv
 * (chatsrv_rtc_setup).
 *
 *   --webrtc              env WIRED_WEBRTC=1; browsers join by plain WebRTC,
 *                         POST /rtc on the QMux port, media on the UDP port
 *   --webrtc-ip a.b.c.d   env WIRED_WEBRTC_IP; the address browsers reach the
 *                         UDP port at. Default: --san-ipv4, else --bind
 *   --webrtc-ip6 x:y::z   env WIRED_WEBRTC_IP6; the same for IPv6, beside or
 *                         instead of it. Default: none
 *   --webrtc-loopback     env WIRED_WEBRTC_LOOPBACK=1; those may be 127.x and
 *                         ::1: only browsers on this host get in, for tests
 *   --webrtc-stun         env WIRED_WEBRTC_STUN=1; answer STUN Binding
 *                         requests on the UDP port. Does not need --webrtc */

#include "common/bytes/iptext/iptext.h"
#include "common/bytes/util/be.h"
#include "moqt_chat/server/cli/chatcfg_impl.h"

/* A switch's variable is "0" (also when unset) or "1". */
static int chatcfg_rtc_env_ok(const char* e) {
  return wired_cstr_eq(e, "0") || wired_cstr_eq(e, "1");
}

static int chatcfg_rtc_env(int argc, char** argv, const char* env) {
  const char* e = wired_envp_get(argc, argv, env);
  e             = e ? e : "0";
  if (!chatcfg_rtc_env_ok(e)) {
    wired_die(
        "WIRED_WEBRTC, WIRED_WEBRTC_STUN, WIRED_WEBRTC_LOOPBACK: expected 0 or "
        "1\n");
  }
  return e[0] == '1';
}

static int chatcfg_rtc_on(
    int argc, char** argv, const char* flag, const char* env) {
  return chatcfg_rtc_env(argc, argv, env) |
         wired_cliargs_flag(argc, argv, flag);
}

static const u8* chatcfg_rtc_default_ip(const chatcfg* cfg) {
  return cfg->have_san_ipv4 ? cfg->san_ipv4 : cfg->opt.run.bind_ipv4;
}

/* 1 with cfg->rtc_ip set, 0 on a malformed address. */
static int chatcfg_rtc_ip(const char* s, chatcfg* cfg) {
  if (s) {
    return wired_cliargs_ipv4(s, cfg->rtc_ip);
  }
  bytes_memcpy(cfg->rtc_ip, chatcfg_rtc_default_ip(cfg), sizeof cfg->rtc_ip);
  return 1;
}

static int chatcfg_rtc_ip6(const char* s, chatcfg* cfg) {
  return !s || iptext_v6_parse(wired_span_cstr(s), cfg->rtc_ip6);
}

/* How many of ip's n octets are not 0. */
static usz chatcfg_rtc_octets(const u8* ip, usz n) {
  usz k = 0;
  for (usz i = 0; i < n; i++) {
    k += ip[i] != 0;
  }
  return k;
}

static int chatcfg_rtc_has6(const chatcfg* cfg) {
  return cfg->rtc && chatcfg_rtc_octets(cfg->rtc_ip6, 16);
}

/* ::1 (RFC 4291 2.5.3) or 127.0.0.0/8. */
static int chatcfg_rtc_is_lo(const chatcfg* cfg) {
  return cfg->rtc_ip[0] == 127 ||
         (cfg->rtc_ip6[15] == 1 && chatcfg_rtc_octets(cfg->rtc_ip6, 16) == 1);
}

static int chatcfg_rtc_any(const chatcfg* cfg) {
  return cfg->rtc || cfg->rtc_stun;
}

/* The workers of a fan-out share the UDP port, and one browser's datagrams
 * would reach any of them. */
static int chatcfg_rtc_fans_out(const chatcfg* cfg) {
  return cfg->opt.kind == WIRED_SRVDRIVER_WORKERS ||
         cfg->opt.kind == WIRED_SRVDRIVER_THREADS;
}

static int chatcfg_rtc_no_worker(const chatcfg* cfg) {
  return chatcfg_rtc_any(cfg) && chatcfg_rtc_fans_out(cfg);
}
static int chatcfg_rtc_no_port(const chatcfg* cfg) {
  return cfg->rtc && !cfg->qmux_port;
}
static int chatcfg_rtc_no_ip(const chatcfg* cfg) {
  return cfg->rtc && !be_get_be32(cfg->rtc_ip) && !chatcfg_rtc_has6(cfg);
}
/* --bind names an IPv4 address, and then the UDP socket has no other. */
static int chatcfg_rtc_bound4(const chatcfg* cfg) {
  return chatcfg_rtc_has6(cfg) && be_get_be32(cfg->opt.run.bind_ipv4);
}
static int chatcfg_rtc_loopback(const chatcfg* cfg) {
  return cfg->rtc && chatcfg_rtc_is_lo(cfg) && !cfg->rtc_loopback;
}

static const struct {
  int (*hit)(const chatcfg* cfg);
  const char* why;
} chatcfg_rtc_errors[] = {
    {chatcfg_rtc_no_worker,
     "--webrtc and --webrtc-stun need a single process: no --workers or "
     "--cores\n"},
    {chatcfg_rtc_no_port,
     "--webrtc needs --qmux-port: browsers join by POST /rtc there\n"},
    {chatcfg_rtc_no_ip,
     "--webrtc needs --webrtc-ip (or WIRED_WEBRTC_IP), --webrtc-ip6, "
     "--san-ipv4 or "
     "--bind\n"},
    {chatcfg_rtc_bound4,
     "--webrtc-ip6: the UDP port is on --bind's IPv4 address only\n"},
    {chatcfg_rtc_loopback,
     "--webrtc: no browser on another host reaches 127.x or ::1; set "
     "--webrtc-ip or "
     "--webrtc-ip6, or "
     "--webrtc-loopback (WIRED_WEBRTC_LOOPBACK=1) for a local test\n"}};

const char* chatcfg_rtc_error(const chatcfg* cfg) {
  for (usz i = 0; i < sizeof chatcfg_rtc_errors / sizeof chatcfg_rtc_errors[0];
       i++) {
    if (chatcfg_rtc_errors[i].hit(cfg)) {
      return chatcfg_rtc_errors[i].why;
    }
  }
  return 0;
}

static const char* chatcfg_rtc_arg(
    int argc, char** argv, const char* flag, const char* env) {
  return wired_cliargs_str(argc, argv, flag, wired_envp_get(argc, argv, env));
}

static void chatcfg_rtc_ips(int argc, char** argv, chatcfg* cfg) {
  if (!chatcfg_rtc_ip(
          chatcfg_rtc_arg(argc, argv, "--webrtc-ip", "WIRED_WEBRTC_IP"), cfg)) {
    wired_die(
        "--webrtc-ip (or WIRED_WEBRTC_IP): expected dotted-quad a.b.c.d\n");
  }
  if (!chatcfg_rtc_ip6(
          chatcfg_rtc_arg(argc, argv, "--webrtc-ip6", "WIRED_WEBRTC_IP6"),
          cfg)) {
    wired_die("--webrtc-ip6 (or WIRED_WEBRTC_IP6): expected an IPv6 address\n");
  }
}

void chatcfg_rtc(int argc, char** argv, chatcfg* cfg) {
  const char* err;
  cfg->rtc = chatcfg_rtc_on(argc, argv, "--webrtc", "WIRED_WEBRTC");
  cfg->rtc_stun =
      chatcfg_rtc_on(argc, argv, "--webrtc-stun", "WIRED_WEBRTC_STUN");
  cfg->rtc_loopback =
      chatcfg_rtc_on(argc, argv, "--webrtc-loopback", "WIRED_WEBRTC_LOOPBACK");
  chatcfg_rtc_ips(argc, argv, cfg);
  err = chatcfg_rtc_error(cfg);
  if (err) {
    wired_die(err);
  }
}
