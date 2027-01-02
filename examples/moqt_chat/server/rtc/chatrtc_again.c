/* A browser's later offer (RFC 9429 4.1.10: an ICE restart, a section added,
 * stopped or turned round): POST /rtc?again=1 with the body "<the session's
 * value>\n<offer SDP>". The value is the proof that it is the same browser:
 * only its own answer carried it. The seat, the id and the room are the
 * session's, so the gate is not asked again. */
#include "common/bytes/text/text.h"
#include "common/bytes/util/ct.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* A value's hex digits as octets; what is none gives no value. */
static int chatrtc_key_read(wired_span hex, u8 out[CHATRTC_KEY_LEN]) {
  int bad = hex.n != (usz)2 * CHATRTC_KEY_LEN;
  for (usz i = 0; !bad && i < CHATRTC_KEY_LEN; i++) {
    int v  = ascii_hex(hex.p[2 * i]) * 16 | ascii_hex(hex.p[2 * i + 1]);
    bad    = v < 0;
    out[i] = (u8)v;
  }
  return !bad;
}

/* The session with this value, or 0. Each is compared in full. */
static chatrtc_sess* chatrtc_key_find(chatrtc* c, const u8* key) {
  chatrtc_sess* s = 0;
  for (usz i = 0; i < CHATRTC_SESSIONS; i++) {
    u8 diff = ct_diff16(c->s[i].key, key);
    if (!diff & (c->s[i].peer >= 0) & chatrtc_live(&c->s[i])) {
      s = &c->s[i];
    }
  }
  return s;
}

static int chatrtc_again_sess(chatrtc* c, chatrtc_ask* a) {
  u8         key[CHATRTC_KEY_LEN];
  wired_span line = bytes_sub(a->body, 0, bytes_find(a->body, 0, '\n'));
  a->sess         = chatrtc_key_read(line, key) ? chatrtc_key_find(c, key) : 0;
  return a->sess != 0;
}

static int chatrtc_again_sdp(chatrtc* c, chatrtc_ask* a) {
  wired_span line;
  (void)c;
  return chatrtc_ask_body(a, &line);
}

static const chatrtc_check chatrtc_agains[] = {
    {chatrtc_ask_rate, 429, "rate-limited"},
    {chatrtc_again_sess, 404, "no-session"},
    {chatrtc_again_sdp, 400, "bad-offer"}};

static int chatrtc_again_answer(chatrtc* c, chatrtc_ask* a, wired_obuf* out) {
  chatrtc_key_line(a->sess, out);
  return c->media.reoffer(
      c->media.ctx, a->now_ms, (usz)a->sess->peer, a->sdp, out);
}

u16 chatrtc_again(chatrtc* c, chatrtc_ask* a, wired_obuf* out) {
  u16 st = chatrtc_checked(
      c, a, chatrtc_agains, sizeof chatrtc_agains / sizeof chatrtc_agains[0],
      out);
  if (st != 200) {
    return st;
  }
  if (!chatrtc_again_answer(c, a, out)) {
    return chatrtc_say(out, 400, wired_span_cstr("bad-offer"));
  }
  chatrtc_lines_set(a->sess, &a->line);
  return 200;
}
