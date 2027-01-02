/* moqt_chat's WebRTC flags (cli/chatcfg.h): parsed here, applied by srv
 * (chatsrv_rtc_setup).
 *
 *   --rtc              env WIRED_RTC=1; browsers join by plain WebRTC,
 *                      POST /rtc on the QMux port, media on the UDP port
 *   --rtc-ip a.b.c.d   env WIRED_RTC_IP; the address browsers reach the UDP
 *                      port at. Default: --san-ipv4, else --bind
 *   --rtc-loopback     env WIRED_RTC_LOOPBACK=1; that address may be 127.x:
 *                      only browsers on this host get in, for tests
 *   --rtc-stun         env WIRED_RTC_STUN=1; answer STUN Binding requests
 *                      on the UDP port. Does not need --rtc */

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
        "WIRED_RTC, WIRED_RTC_STUN, WIRED_RTC_LOOPBACK: expected 0 or 1\n");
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
  return cfg->rtc && !be_get_be32(cfg->rtc_ip);
}
static int chatcfg_rtc_loopback(const chatcfg* cfg) {
  return cfg->rtc && cfg->rtc_ip[0] == 127 && !cfg->rtc_loopback;
}

static const struct {
  int (*hit)(const chatcfg* cfg);
  const char* why;
} chatcfg_rtc_errors[] = {
    {chatcfg_rtc_no_worker,
     "--rtc and --rtc-stun need a single process: no --workers or --cores\n"},
    {chatcfg_rtc_no_port,
     "--rtc needs --qmux-port: browsers join by POST /rtc there\n"},
    {chatcfg_rtc_no_ip,
     "--rtc needs --rtc-ip (or WIRED_RTC_IP), --san-ipv4 or --bind\n"},
    {chatcfg_rtc_loopback,
     "--rtc: no browser on another host reaches 127.x; set --rtc-ip, or "
     "--rtc-loopback (WIRED_RTC_LOOPBACK=1) for a local test\n"}};

const char* chatcfg_rtc_error(const chatcfg* cfg) {
  for (usz i = 0; i < sizeof chatcfg_rtc_errors / sizeof chatcfg_rtc_errors[0];
       i++) {
    if (chatcfg_rtc_errors[i].hit(cfg)) {
      return chatcfg_rtc_errors[i].why;
    }
  }
  return 0;
}

void chatcfg_rtc(int argc, char** argv, chatcfg* cfg) {
  const char* ip = wired_cliargs_str(
      argc, argv, "--rtc-ip", wired_envp_get(argc, argv, "WIRED_RTC_IP"));
  const char* err;
  cfg->rtc      = chatcfg_rtc_on(argc, argv, "--rtc", "WIRED_RTC");
  cfg->rtc_stun = chatcfg_rtc_on(argc, argv, "--rtc-stun", "WIRED_RTC_STUN");
  cfg->rtc_loopback =
      chatcfg_rtc_on(argc, argv, "--rtc-loopback", "WIRED_RTC_LOOPBACK");
  if (!chatcfg_rtc_ip(ip, cfg)) {
    wired_die("--rtc-ip (or WIRED_RTC_IP): expected dotted-quad a.b.c.d\n");
  }
  err = chatcfg_rtc_error(cfg);
  if (err) {
    wired_die(err);
  }
}
