/* What the bridge and STUN counted, as a line every 10 s, and what a WebRTC
 * peer's media went through, as lines when it ends. */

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

int chatsrv_rtclog_due(
    chatsrv_rtclog* l, u64 now_ms, const chatsrv_rtclog_tally* t) {
  int moved = !bytes_span_eq(
      wired_span_of((const u8*)t, sizeof *t),
      wired_span_of((const u8*)&l->told, sizeof l->told));
  if (now_ms < l->next_ms) {
    return 0;
  }
  l->next_ms = now_ms + 10000;
  l->told    = *t;
  return moved;
}

typedef struct {
  const char* name;
  u64         n;
} chatsrv_rtclog_row;

/* The line being written. views: p=caller */
typedef struct {
  char* p;
  usz   cap, at;
} chatsrv_rtclog_out;

static void chatsrv_rtclog_rows(
    chatsrv_rtclog_out* o, const chatsrv_rtclog_row* r, usz n) {
  for (usz i = 0; i < n; i++) {
    o->at += wired_snprintf(
        o->p + o->at, o->cap - o->at, " %s=%llu", r[i].name, r[i].n);
  }
}

static void chatsrv_rtclog_peers(
    chatsrv_rtclog_out* o, const wired_rtc_counts* n) {
  const chatsrv_rtclog_row rows[] = {
      {"refused", n->refused},       {"stray", n->stray},
      {"stun_muted", n->stun_muted}, {"handshakes_bad", n->handshakes},
      {"timeouts", n->timeouts},     {"lapsed", n->lapsed},
      {"srtp_bad", n->srtp_bad},     {"replayed", n->replayed},
      {"unrouted", n->unrouted},     {"breakers", n->breakers}};
  chatsrv_rtclog_rows(o, rows, sizeof rows / sizeof rows[0]);
}

static void chatsrv_rtclog_rest(
    chatsrv_rtclog_out* o, const chatsrv_rtclog_tally* t) {
  const chatsrv_rtclog_row rows[] = {
      {"opus_bad", t->opus_bad},
      {"msg_bad", t->msg_bad},
      {"stun_answered", t->stun_answered},
      {"stun_dropped", t->stun_dropped}};
  chatsrv_rtclog_rows(o, rows, sizeof rows / sizeof rows[0]);
}

void chatsrv_rtclog_text(char* line, usz cap, const chatsrv_rtclog_tally* t) {
  chatsrv_rtclog_out o = {line, cap, 0};
  o.at                 = wired_snprintf(line, cap, "moqt rtc(10s):");
  chatsrv_rtclog_peers(&o, &t->rtc);
  chatsrv_rtclog_rest(&o, t);
  wired_snprintf(line + o.at, cap - o.at, "\n");
}

void chatsrv_rtclog_step(
    chatsrv_rtclog* l, u64 now_ms, const chatsrv_rtclog_tally* t) {
  char line[CHATSRV_RTCLOG_LINE];
  if (chatsrv_rtclog_due(l, now_ms, t)) {
    chatsrv_rtclog_text(line, sizeof line, t);
    wired_log_str(line);
  }
}
