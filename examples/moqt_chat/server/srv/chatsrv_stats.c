/* moqt_chat's two stats log lines: the relay line ("moqt relay: " at
 * shutdown, "moqt relay(10s): " from the step timer) and the rooms
 * admission-counter line. */

#include "moqt_chat/server/srv/chatsrv_impl.h"

/* The relay-stats fields up to rel_overflow, after label. */
static usz chatsrv_stats_head(
    char* line, usz cap, const wired_moqt_hub* hub, const char* label) {
  wired_srvrun_wt_usage u; /* the loop's env owns the datagram ring */
  wired_server_wt_usage(&u);
  return wired_snprintf(
      line, cap,
      "%ssent=%llu dropped=%llu frag_dropped=%llu open_dropped=%llu reset=%llu "
      "relay_full=%llu rel_capped=%llu live_sent=%llu live_dropped=%llu "
      "dg_sent=%llu "
      "dg_dropped=%llu dg_evicted=%llu dg_bad=%llu rel_stall=%llu "
      "rel_overflow=%llu ",
      label, (u64)hub->stat_relay_sent, (u64)hub->stat_relay_drop,
      (u64)hub->stat_frag_drop, (u64)hub->stat_open_drop,
      (u64)hub->stat_relay_reset, (u64)hub->stat_relay_full,
      (u64)hub->stat_rel_capped, (u64)hub->stat_live_sent,
      (u64)hub->stat_live_drop, (u64)hub->stat_dg_sent, (u64)hub->stat_dg_drop,
      u.datagrams_evicted, (u64)hub->stat_dg_bad, (u64)hub->stat_rel_stall,
      (u64)hub->stat_rel_overflow);
}

/* The relay-stats fields from sessions on, through the newline. */
static void chatsrv_stats_tail(char* line, usz cap, const chatsrv* v) {
  wired_snprintf(
      line, cap,
      "sessions=%llu closed=%llu rel_wait=%llu rel_sent=%llu rel_refused=%llu "
      "rel_rings=%llu rel_in=%llu rel_fin_in=%llu rel_fin_out=%llu "
      "rel_hold=%llu rel_early=%llu\n",
      v->sessions_live, v->sessions_closed, (u64)v->hub.stat_rel_wait,
      (u64)v->hub.stat_rel_sent, (u64)v->hub.stat_rel_refused,
      (u64)v->hub.stat_rel_rings, (u64)v->hub.stat_rel_in_bytes,
      (u64)v->hub.stat_rel_fin_in, (u64)v->hub.stat_rel_fin_out,
      (u64)v->hub.stat_rel_hold, (u64)v->hub.stat_rel_early_return);
}

/* One line with the hub's cumulative relay outcomes, so a measurement run
 * can compare server-side drops against the receivers' own sequence gaps.
 * label is "moqt relay: " at shutdown and "moqt relay(10s): " from the
 * periodic on_step timer -- one format, so log-scraping regexes match
 * both. */
static void chatsrv_log_stats(const chatsrv* v, const char* label) {
  char line[1024]; /* label (<=17) + 26 field labels (~310 chars) + 26
                      u64s at 20 digits (520) + newline/NUL = ~850 worst
                      case; 1024 keeps headroom */
  usz at = chatsrv_stats_head(line, sizeof line, &v->hub, label);
  chatsrv_stats_tail(line + at, sizeof line - at, v);
  wired_log_str(line);
}

void chatsrv_log_final(const chatsrv* v) {
  chatsrv_log_stats(v, "moqt relay: ");
}

/* " <token>=<count>" for reason r ("setup-timeout" has no token). */
static usz chatsrv_stats_room_count(
    const chatsrv* v, char* line, usz cap, usz n, chatroom_reason r) {
  char       num[24];
  wired_span tok = chatroom_reason_token(r);
  n              = wired_cstr_append(line, cap, n, wired_span_cstr(" "));
  n              = wired_cstr_append(
      line, cap, n, tok.n ? tok : wired_span_cstr("setup-timeout"));
  wired_snprintf(num, sizeof num, "=%llu", (u64)v->gate.rooms.refused[r]);
  return wired_cstr_append(line, cap, n, wired_span_cstr(num));
}

/* The rooms line's worst case: head "moqt rooms: admitted=<20> refused"
 * (49), per reason " <token>=<20>" (22 + its token), lobby
 * " lobby=<20> lobby_busy=<20>" (59), newline and NUL (2). Today's 14
 * tokens sum to 167 bytes, so 49 + 167 + 308 + 59 + 2 = 585; the size
 * below gives every reason the longest token ("invalid-authority"), so a
 * new reason grows the line with CHATROOM_R_N. */
#define CHATSRV_ROOMS_TOKEN_MAX 17
#define CHATSRV_ROOMS_LINE \
  (49 + (CHATROOM_R_N - 1) * (22 + CHATSRV_ROOMS_TOKEN_MAX) + 59 + 2)

/* The admission counters: admitted, then refusals per reason token. */
static void chatsrv_log_rooms(const chatsrv* v) {
  char                  line[CHATSRV_ROOMS_LINE];
  usz                   n;
  wired_srvrun_wt_usage use;
  wired_snprintf(
      line, sizeof line, "moqt rooms: admitted=%llu refused",
      (u64)v->gate.rooms.refused[CHATROOM_R_NONE]);
  n = wired_cstr_len(line);
  for (usz r = 1; r < CHATROOM_R_N; r++) {
    n = chatsrv_stats_room_count(v, line, sizeof line, n, (chatroom_reason)r);
  }
  wired_server_wt_usage(&use);
  n = chatlobby_log(
      line, sizeof line, n, v->gate.lobby_opened, use.aux_refused);
  wired_cstr_append(line, sizeof line, n, wired_span_cstr("\n"));
  wired_log_str(line);
}

/* The periodic line is worth printing only while a session is live, plus
 * one more time after the last one closes (so the final closed= count
 * lands). An idle hub stays quiet: 8 hours of all-zero lines once buried
 * the startup cert fingerprint in docker logs. */
static int chatsrv_stats_moved(chatsrv* v) {
  int moved =
      v->sessions_live != 0 || v->sessions_closed != v->stats_last_closed;
  v->stats_last_closed = v->sessions_closed;
  return moved;
}

void chatsrv_stats_step(chatsrv* v, u64 now_ms) {
  if (now_ms < v->stats_next_ms) {
    return;
  }
  v->stats_next_ms = now_ms + 10000;
  if (chatsrv_stats_moved(v)) {
    chatsrv_log_stats(v, "moqt relay(10s): ");
    chatsrv_log_rooms(v);
  }
}
