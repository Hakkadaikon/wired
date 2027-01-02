/* The hub's io ops on a virtual session (rtc/chatrtc.h). They run inside hub
 * code, so each only reads what it got: control messages into flags, Objects
 * on to the browser. Everything is taken at once, so a browser that is slow
 * or gone never holds anything in the hub. */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

static chatrtc_sess* chatrtc_io_sess(chatrtc* c, wired_wt_session* wt) {
  chatrtc_sess* s = (chatrtc_sess*)(void*)wt;
  return chatrtc_owns(c, wt) && chatrtc_live(s) ? s : 0;
}

static void chatrtc_io_data(
    chatrtc* c, chatrtc_sess* s, u64 sid, wired_span d, int fin) {
  chatrtc_rx_data(c, s, sid, d);
  if (fin) {
    chatrtc_rx_end(s, sid);
  }
}

/* The hub's own streams are 3, 7, ...; the others are requests. */
static void chatrtc_io_take(
    chatrtc* c, chatrtc_sess* s, u64 sid, wired_span d, int fin) {
  int data = (sid & 3) == 3 && sid != s->ctl_sid;
  s->sent += d.n;
  (data ? chatrtc_io_data : chatrtc_rep)(c, s, sid, d, fin);
}

i64 chatrtc_uni(chatrtc* c, wired_wt_session* wt, wired_span d, int fin) {
  chatrtc_sess* s   = chatrtc_io_sess(c, wt);
  usz           off = 0;
  u64           sid;
  if (!s) {
    return -1;
  }
  sid = s->hub_uni;
  s->hub_uni += 4;
  if (moqdata_classify(d, &off) == MOQDATA_STREAM_CONTROL) {
    s->ctl_sid = sid;
  } else {
    chatrtc_rx_begin(s, sid);
  }
  chatrtc_io_take(c, s, sid, d, fin);
  return (i64)sid;
}

int chatrtc_send(
    chatrtc* c, wired_wt_session* wt, u64 sid, wired_span d, int fin) {
  chatrtc_sess* s = chatrtc_io_sess(c, wt);
  if (s) {
    chatrtc_io_take(c, s, sid, d, fin);
  }
  return s != 0;
}

int chatrtc_dgram(chatrtc* c, wired_wt_session* wt, wired_span d) {
  chatrtc_sess* s = chatrtc_io_sess(c, wt);
  if (s) {
    s->sent += d.n;
    chatrtc_rx_dgram(c, s, d);
  }
  return s != 0;
}

int chatrtc_shut(
    chatrtc* c, wired_wt_session* wt, u32 code, wired_span reason) {
  chatrtc_sess* s = chatrtc_io_sess(c, wt);
  if (s) {
    chatrtc_note_close(s, code, reason);
  }
  return s != 0;
}

u64 chatrtc_sent(const chatrtc* c, const wired_wt_session* wt) {
  const chatrtc_sess* s = (const chatrtc_sess*)(const void*)wt;
  return chatrtc_owns(c, wt) ? s->sent : 0;
}
