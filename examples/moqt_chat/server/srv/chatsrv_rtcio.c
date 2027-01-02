/* The hub's io table with the WebRTC bridge's sessions (rtc/chatrtc.h) taken
 * out: an op on one of those goes to the bridge, any other to the table that
 * was there. A bridge session is no connection of the server's, so nothing
 * that looks one up may see it. The ops have no context argument, so the two
 * are held here, as app/moqt/qraw/moqrawio.h holds its backend. */

#include "moqt_chat/server/srv/chatsrv_impl.h"

static chatrtc*      chatsrv_rtcio_c;
static wired_moqt_io chatsrv_rtcio_base;

static int chatsrv_rtcio_mine(const wired_wt_session* s) {
  return chatrtc_owns(chatsrv_rtcio_c, s);
}

/* --- to the bridge --- */

/* Refused: the hub then serves a fill from its cache. */
static i64 chatsrv_rtcio_bidi(wired_wt_session* s, wired_span d) {
  return chatsrv_rtcio_mine(s) ? -1 : chatsrv_rtcio_base.open_bidi_stream(s, d);
}

static int chatsrv_rtcio_send(
    wired_wt_session* s, u64 sid, wired_span d, int fin) {
  return chatsrv_rtcio_mine(s) ? chatrtc_send(chatsrv_rtcio_c, s, sid, d, fin)
                               : chatsrv_rtcio_base.stream_send(s, sid, d, fin);
}

static i64 chatsrv_rtcio_uni(wired_wt_session* s, wired_span d) {
  return chatsrv_rtcio_mine(s) ? chatrtc_uni(chatsrv_rtcio_c, s, d, 1)
                               : chatsrv_rtcio_base.send_uni(s, d);
}

static i64 chatsrv_rtcio_open(wired_wt_session* s, wired_span d) {
  return chatsrv_rtcio_mine(s) ? chatrtc_uni(chatsrv_rtcio_c, s, d, 0)
                               : chatsrv_rtcio_base.open_uni_stream(s, d);
}

static i64 chatsrv_rtcio_uni2(
    wired_wt_session* s, wired_span head, wired_span body) {
  i64 sid;
  if (!chatsrv_rtcio_mine(s)) {
    return chatsrv_rtcio_base.send_uni2(s, head, body);
  }
  sid = chatrtc_uni(chatsrv_rtcio_c, s, head, 0);
  if (sid >= 0) {
    chatrtc_send(chatsrv_rtcio_c, s, (u64)sid, body, 1);
  }
  return sid;
}

static int chatsrv_rtcio_end(wired_wt_session* s, u64 sid) {
  return chatrtc_send(chatsrv_rtcio_c, s, sid, wired_span_of(0, 0), 1);
}

static int chatsrv_rtcio_fin(wired_wt_session* s, u64 sid) {
  return chatsrv_rtcio_mine(s) ? chatsrv_rtcio_end(s, sid)
                               : chatsrv_rtcio_base.stream_fin(s, sid);
}

static int chatsrv_rtcio_reset(wired_wt_session* s, u64 sid, u32 code) {
  return chatsrv_rtcio_mine(s) ? chatsrv_rtcio_end(s, sid)
                               : chatsrv_rtcio_base.stream_reset(s, sid, code);
}

static int chatsrv_rtcio_reply(wired_wt_session* s, u64 sid, wired_span d) {
  return chatsrv_rtcio_mine(s)
             ? chatrtc_send(chatsrv_rtcio_c, s, sid, d, 0)
             : chatsrv_rtcio_base.stream_reply_open(s, sid, d);
}

static int chatsrv_rtcio_dgram(wired_wt_session* s, wired_span d) {
  return chatsrv_rtcio_mine(s) ? chatrtc_dgram(chatsrv_rtcio_c, s, d)
                               : chatsrv_rtcio_base.send_datagram(s, d);
}

static int chatsrv_rtcio_close(wired_wt_session* s, u32 code, wired_span why) {
  return chatsrv_rtcio_mine(s) ? chatrtc_shut(chatsrv_rtcio_c, s, code, why)
                               : chatsrv_rtcio_base.close_session(s, code, why);
}

static u64 chatsrv_rtcio_sent(wired_wt_session* s) {
  return chatsrv_rtcio_mine(s) ? chatrtc_sent(chatsrv_rtcio_c, s)
                               : chatsrv_rtcio_base.bytes_sent(s);
}

/* --- what means nothing where everything is taken at once --- */

static int chatsrv_rtcio_hold(wired_wt_session* s, u64 sid, int hold) {
  return chatsrv_rtcio_mine(s) ||
         chatsrv_rtcio_base.stream_hold(s, sid, hold) != 0;
}

static int chatsrv_rtcio_prio(wired_wt_session* s, u64 sid, u8 urgency) {
  return chatsrv_rtcio_mine(s) ||
         chatsrv_rtcio_base.stream_priority(s, sid, urgency) != 0;
}

static int chatsrv_rtcio_stop(wired_wt_session* s, u64 sid, u32 code) {
  return chatsrv_rtcio_mine(s) ||
         chatsrv_rtcio_base.stream_stop(s, sid, code) != 0;
}

static int chatsrv_rtcio_sched(
    wired_wt_session* s, u64 sid, const wired_wt_sched* k) {
  return chatsrv_rtcio_mine(s) ||
         chatsrv_rtcio_base.stream_sched(s, sid, k) != 0;
}

static int chatsrv_rtcio_inflight(wired_wt_session* s, u64 sid) {
  return !chatsrv_rtcio_mine(s) &&
         chatsrv_rtcio_base.stream_inflight(s, sid) != 0;
}

/* (usz)-1: no limit. */
static usz chatsrv_rtcio_budget(wired_wt_session* s) {
  return chatsrv_rtcio_mine(s) ? (usz)-1 : chatsrv_rtcio_base.send_budget(s);
}

/* 0 for these: none, or not known. */
static u64 chatsrv_rtcio_kbps(wired_wt_session* s) {
  return chatsrv_rtcio_mine(s) ? 0 : chatsrv_rtcio_base.est_kbps(s);
}

static u64 chatsrv_rtcio_unsent(wired_wt_session* s, u64 sid) {
  return chatsrv_rtcio_mine(s) ? 0 : chatsrv_rtcio_base.stream_unsent(s, sid);
}

static u64 chatsrv_rtcio_rtt(wired_wt_session* s) {
  return chatsrv_rtcio_mine(s) ? 0 : chatsrv_rtcio_base.min_rtt_ms(s);
}

void chatsrv_rtcio_wrap(wired_moqt_io* io, chatrtc* c) {
  chatsrv_rtcio_c    = c;
  chatsrv_rtcio_base = *io;
  *io                = (wired_moqt_io){
      .open_bidi_stream  = chatsrv_rtcio_bidi,
      .stream_send       = chatsrv_rtcio_send,
      .send_uni          = chatsrv_rtcio_uni,
      .open_uni_stream   = chatsrv_rtcio_open,
      .stream_fin        = chatsrv_rtcio_fin,
      .stream_reset      = chatsrv_rtcio_reset,
      .send_uni2         = chatsrv_rtcio_uni2,
      .send_datagram     = chatsrv_rtcio_dgram,
      .stream_hold       = chatsrv_rtcio_hold,
      .send_budget       = chatsrv_rtcio_budget,
      .close_session     = chatsrv_rtcio_close,
      .stream_reply_open = chatsrv_rtcio_reply,
      .stream_priority   = chatsrv_rtcio_prio,
      .stream_stop       = chatsrv_rtcio_stop,
      .est_kbps          = chatsrv_rtcio_kbps,
      .stream_sched      = chatsrv_rtcio_sched,
      .stream_inflight   = chatsrv_rtcio_inflight,
      .stream_unsent     = chatsrv_rtcio_unsent,
      .min_rtt_ms        = chatsrv_rtcio_rtt,
      .bytes_sent        = chatsrv_rtcio_sent};
}
