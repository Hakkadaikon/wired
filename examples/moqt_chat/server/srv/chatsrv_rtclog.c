/* What a WebRTC peer's media went through, as log lines when it ends. */

#include "moqt_chat/server/srv/chatsrv_impl.h"

/* Nothing was asked for, sent again or lost. */
static int chatsrv_rtclog_smooth(const wired_rtc_tally* t) {
  static const wired_rtc_tally none;
  return bytes_span_eq(
      wired_span_of((const u8*)t, sizeof *t),
      wired_span_of((const u8*)&none, sizeof none));
}

/* One line for the peer's audio (kind 0) or video (1), in and out as seen
 * from here; none when there is nothing to tell, so that offers nobody came
 * up with write nothing. */
static void chatsrv_rtclog_kind(const wired_rtc* r, usz peer, int kind) {
  static const char* const names[] = {"audio", "video"};
  char                     line[200]; /* 7 numbers of 20 digits, 60 of text */
  wired_rtc_tally          t = {0};
  wired_rtc_tally_of(r, peer, kind, &t);
  if (chatsrv_rtclog_smooth(&t)) {
    return;
  }
  wired_snprintf(
      line, sizeof line,
      "moqt rtc peer=%u %s: nack_in=%u nack_out=%u pli_in=%u pli_out=%u "
      "rtx=%u lost=%u\n",
      (u32)peer, names[kind], t.nack_in, t.nack_out, t.pli_in, t.pli_out,
      t.resent, t.lost);
  wired_log_str(line);
}

void chatsrv_rtclog_gone(const wired_rtc* r, usz peer) {
  chatsrv_rtclog_kind(r, peer, 0);
  chatsrv_rtclog_kind(r, peer, 1);
}
