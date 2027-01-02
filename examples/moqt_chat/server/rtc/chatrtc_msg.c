/* The data channel (rtc/chatrtc.h). Up: a text message is one chat Object.
 * Down, binary: kind u8 | from u8 (1..4) | payload, where kind 0 is a chat
 * Object's payload as it came, 1 and 2 say that from joined or left. */
#include "moqt_chat/server/rtc/chatrtc_impl.h"

enum { CHATRTC_MSG_CHAT, CHATRTC_MSG_JOINED, CHATRTC_MSG_LEFT };
/* moqtAttachmentWire.ts: the text part of a message, and a chunk of one of
 * its attachments, which the data channel does not carry. */
#define CHATRTC_MARK_TEXT 0xFE
#define CHATRTC_MARK_CHUNK 0xFD
#define CHATRTC_TEXT_HDR 8

static int chatrtc_msg_send(
    chatrtc* c, chatrtc_sess* s, usz j, u8 kind, wired_span body) {
  c->msg[0] = kind;
  c->msg[1] = (u8)(chatrtc_mate_id(s, j) + 1);
  bytes_memcpy(c->msg + 2, body.p, body.n);
  return c->media.send_msg(
      c->media.ctx, (usz)s->peer, 0, wired_span_of(c->msg, 2 + body.n));
}

int chatrtc_msg_presence(chatrtc* c, chatrtc_sess* s, usz j, int on) {
  return chatrtc_msg_send(
      c, s, j, on ? CHATRTC_MSG_JOINED : CHATRTC_MSG_LEFT,
      wired_span_of(c->msg, 0));
}

/* The text is one of the product's own messages, which it marks with a NUL
 * (moqtClient.ts NICKNAME_MARKER). Its decoder drops a byte order mark, so
 * one in front hides nothing. */
static int chatrtc_text_marked(wired_span t) {
  static const u8 bom[] = {0xEF, 0xBB, 0xBF};
  wired_span      head  = bytes_sub(t, 0, u64_min(t.n, sizeof bom));
  usz at = bytes_span_eq(head, wired_span_of(bom, sizeof bom)) ? sizeof bom : 0;
  return at < t.n && t.p[at] == 0;
}

/* The text of a chat Object that is not empty, framed or bare. */
static wired_span chatrtc_msg_text(wired_span p) {
  usz at = p.p[0] == CHATRTC_MARK_TEXT ? CHATRTC_TEXT_HDR : 0;
  return bytes_sub(p, u64_min(at, p.n), p.n);
}

/* p is neither an attachment's chunk nor one of the product's own. */
static int chatrtc_msg_shown(wired_span p) {
  return p.p[0] != CHATRTC_MARK_CHUNK &&
         !chatrtc_text_marked(chatrtc_msg_text(p));
}

static int chatrtc_msg_fits(wired_span p) {
  return p.n != 0 && p.n <= CHATRTC_OBJ_MAX && chatrtc_msg_shown(p);
}

void chatrtc_msg_obj(
    chatrtc* c, chatrtc_sess* s, usz j, usz kind, const chatrtc_obj* o) {
  (void)kind;
  if (chatrtc_msg_fits(o->payload) &&
      !chatrtc_msg_send(c, s, j, CHATRTC_MSG_CHAT, o->payload)) {
    c->drop_msg++;
  }
}

/* The Object's payload: 0xFE | message id u32 | attachments u8 (none) |
 * length u16 | text. */
static usz chatrtc_text_put(chatrtc_sess* s, wired_span text, u8* b) {
  b[0] = CHATRTC_MARK_TEXT;
  be_put_be32(b + 1, s->message_id++);
  b[5] = 0;
  be_put_be16(b + 6, (u16)text.n);
  bytes_memcpy(b + CHATRTC_TEXT_HDR, text.p, text.n);
  return CHATRTC_TEXT_HDR + text.n;
}

/* A text as the whole stream of its own Group. */
static void chatrtc_text_send(chatrtc* c, chatrtc_sess* s, wired_span text) {
  u8         b[CHATRTC_TEXT_HDR + CHATRTC_TEXT_MAX];
  wired_obuf o = obuf_of(c->tx, sizeof c->tx);
  usz        n = chatrtc_text_put(s, text, b);
  chatrtc_group_hdr(s, CHATRTC_CHAT, s->chat_group++, &o);
  moqdata_obj_put(wired_mspan_of(o.p, o.cap), &o.len, 0, wired_span_of(b, n));
  c->hub.stream(
      c->hub.ctx, chatrtc_wt(s), chatrtc_uni_next(s),
      wired_span_of(c->tx, o.len), 1);
}

static int chatrtc_text_ok(int text, wired_span msg) {
  return text && msg.n - 1 < CHATRTC_TEXT_MAX && !chatrtc_text_marked(msg);
}

void chatrtc_on_msg(void* ctx, usz peer, int text, wired_span msg) {
  chatrtc*      c  = ctx;
  chatrtc_sess* s  = chatrtc_by_peer(c, peer);
  int           ok = chatrtc_text_ok(text, msg);
  if (s && ok) {
    chatrtc_text_send(c, s, msg);
  }
  c->drop_msg += !ok;
}
