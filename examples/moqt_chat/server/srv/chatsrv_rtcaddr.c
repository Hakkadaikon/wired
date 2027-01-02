/* Where browsers reach the UDP port (--webrtc-ip, --webrtc-ip6): the candidates
 * of every answer, and the log line that names them. */

#include "common/bytes/util/be.h"
#include "moqt_chat/server/srv/chatsrv_impl.h"

/* An address nobody set is all zeroes. */
static int chatsrv_rtcaddr_set(const u8* ip, usz n) {
  u8 any = 0;
  for (usz i = 0; i < n; i++) {
    any |= ip[i];
  }
  return any != 0;
}

/* Where browsers reach the UDP port: one address of each family, or of the
 * one that is configured; IPv6 first, as RFC 6724 2.1 orders them. Returns
 * how many. */
usz chatsrv_rtcaddr_list(const chatcfg* cfg, rtcaddr out[2]) {
  usz n  = (usz)chatsrv_rtcaddr_set(cfg->rtc_ip6, sizeof cfg->rtc_ip6);
  out[0] = out[1] = (rtcaddr){.port = cfg->opt.port};
  bytes_memcpy(out[0].addr, cfg->rtc_ip6, sizeof cfg->rtc_ip6);
  out[0].v6 = (u8)n;
  if (chatsrv_rtcaddr_set(cfg->rtc_ip, sizeof cfg->rtc_ip)) {
    bytes_memcpy(out[n++].addr, cfg->rtc_ip, sizeof cfg->rtc_ip);
  }
  return n;
}

static void chatsrv_rtcaddr_say4(const chatcfg* cfg) {
  const u8* a = cfg->rtc_ip;
  char      line[32];
  if (chatsrv_rtcaddr_set(a, sizeof cfg->rtc_ip)) {
    wired_snprintf(
        line, sizeof line, ", IPv4 %u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    wired_log_str(line);
  }
}

static void chatsrv_rtcaddr_say6(const chatcfg* cfg) {
  const u8* b = cfg->rtc_ip6;
  char      line[64];
  if (chatsrv_rtcaddr_set(b, sizeof cfg->rtc_ip6)) {
    wired_snprintf(
        line, sizeof line, ", IPv6 %x:%x:%x:%x:%x:%x:%x:%x", be_get_be16(b),
        be_get_be16(b + 2), be_get_be16(b + 4), be_get_be16(b + 6),
        be_get_be16(b + 8), be_get_be16(b + 10), be_get_be16(b + 12),
        be_get_be16(b + 14));
    wired_log_str(line);
  }
}

#define CHATSRV_RTCADDR_LINE 64

/* What is on (one of the two at least) and where. */
static void chatsrv_rtcaddr_head(char* line, usz cap, const chatcfg* cfg) {
  static const char* const on[] = {
      "", "STUN only", "POST " CHATSRV_RTC_PATH,
      "POST " CHATSRV_RTC_PATH ", STUN"};
  wired_snprintf(
      line, cap, "moqt rtc: %s, udp port %u",
      on[2 * !!cfg->rtc + !!cfg->rtc_stun], (u32)cfg->opt.port);
}

/* The addresses the answers name, for the operator to compare with what the
 * outside sees. */
void chatsrv_rtcaddr_say(const chatcfg* cfg) {
  char line[CHATSRV_RTCADDR_LINE];
  chatsrv_rtcaddr_head(line, sizeof line, cfg);
  wired_log_str(line);
  if (cfg->rtc) {
    chatsrv_rtcaddr_say4(cfg);
    chatsrv_rtcaddr_say6(cfg);
  }
  wired_log_str("\n");
}
