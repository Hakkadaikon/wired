#include "app/http1/ws/wsconn_impl.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

/* RFC 6455 5.4 (fragmentation), 5.5 (control frames), 7 (closing). A
 * header is gathered a byte at a time until wsfr_parse completes it; the
 * payload is then unmasked into the message buffer (data) or ctl
 * (control). */

void wsconn_init(wsconn* w, u64 max_msg) {
  bytes_memset(w, 0, sizeof *w);
  w->max_msg = u64_min(max_msg, WSCONN_MSG_CAP);
}

/* 5.4: a continuation only inside a message, a new data frame only
 * outside one; control frames may come anywhere. */
static int wsconn_seq_ok(const wsconn* w, u8 op) {
  return (op & 0x08) || ((op == WSFR_OP_CONT) == (w->op != 0));
}

/* 1002 out of order, 1003 for text (draft-lcurley-qmux-websocket-01 4.1:
 * a connection error; 7.4.1: a type it cannot accept), else 0. */
static u16 wsconn_seq(const wsconn* w) {
  return wsconn_seq_ok(w, w->h.opcode)
             ? (u16)((w->h.opcode == WSFR_OP_TEXT) * 1003)
             : 1002;
}

/* 5.1: a client frame must be masked. */
static u16 wsconn_check(const wsconn* w) {
  return w->h.masked ? wsconn_seq(w) : 1002;
}

static void wsconn_none(wsconn* w, const wsconn_cb* cb) { (void)w, (void)cb; }

/* A data frame is in the buffer; on FIN the message goes out, unless
 * our Close is out (then it is read only to find the peer's Close). */
static void wsconn_data(wsconn* w, const wsconn_cb* cb) {
  w->msg_n += (usz)w->h.len;
  w->op = (u8)(!w->h.fin * WSFR_OP_BINARY);
  if (!w->h.fin) {
    return;
  }
  if (!w->closed) {
    cb->on_msg(cb->ctx, wired_span_of(w->msg, w->msg_n));
  }
  w->msg_n = 0;
}

/* Text never gets here (wsconn_check); reserved opcodes fail in
 * wsfr_parse. */
static void (*const wsconn_on[16])(wsconn*, const wsconn_cb*) = {
    wsconn_data,       wsconn_none, wsconn_data, wsconn_none,
    wsconn_none,       wsconn_none, wsconn_none, wsconn_none,
    wsconn_peer_close, wsconn_ping, wsconn_none, wsconn_none,
    wsconn_none,       wsconn_none, wsconn_none, wsconn_none,
};

static void wsconn_done(wsconn* w, const wsconn_cb* cb) {
  w->inp = 0;
  wsconn_on[w->h.opcode](w, cb);
}

static void wsconn_begin(wsconn* w, const wsconn_cb* cb) {
  u16 bad = wsconn_check(w);
  if (bad) {
    wsconn_fail(w, bad);
    return;
  }
  w->inp = 1;
  w->got = 0;
  if (w->h.len == 0) {
    wsconn_done(w, cb);
  }
}

/* The largest payload the frame being read may carry (10.4): the room
 * left in the message for data, 125 for control frames. */
static u64 wsconn_room(const wsconn* w) {
  return (w->hb[0] & 0x08) ? WSFR_CTL_MAX : w->max_msg - w->msg_n;
}

static const u16 wsconn_res_code[] = {[WSFR_BAD] = 1002, [WSFR_TOOBIG] = 1009};

static void wsconn_hdr_byte(wsconn* w, u8 b, const wsconn_cb* cb) {
  wsfr_res r;
  w->hb[w->hn++] = b;
  r = wsfr_parse(wired_span_of(w->hb, w->hn), &w->h, wsconn_room(w));
  if (r == WSFR_OK) {
    w->hn = 0;
    wsconn_begin(w, cb);
    return;
  }
  if (r != WSFR_NEED) {
    wsconn_fail(w, wsconn_res_code[r]);
  }
}

static u8* wsconn_dst(wsconn* w) {
  return (w->h.opcode & 0x08) ? w->ctl : w->msg + w->msg_n;
}

static usz wsconn_payload(wsconn* w, wired_span in, const wsconn_cb* cb) {
  usz k   = (usz)u64_min(w->h.len - w->got, in.n);
  u8* dst = wsconn_dst(w) + w->got;
  bytes_memcpy(dst, in.p, k);
  wsfr_unmask(dst, k, w->h.key, w->got);
  w->got += k;
  if (w->got == w->h.len) {
    wsconn_done(w, cb);
  }
  return k;
}

static usz wsconn_step(wsconn* w, wired_span in, const wsconn_cb* cb) {
  if (w->inp) {
    return wsconn_payload(w, in, cb);
  }
  wsconn_hdr_byte(w, in.p[0], cb);
  return 1;
}

/* 7.1.7: nothing is read after a failure; 7.1.1: nor after the peer's
 * Close. */
static int wsconn_reads(const wsconn* w) { return !w->fail && !w->peer; }

int wsconn_feed(
    wsconn*     w,
    wired_span  in,
    wired_obuf* out,
    int (*on_msg)(void* ctx, wired_span msg),
    void* ctx,
    u64   now_ms) {
  wsconn_cb cb  = {on_msg, ctx, now_ms};
  usz       off = 0;
  while (off < in.n && wsconn_reads(w)) {
    off += wsconn_step(w, bytes_sub(in, off, in.n), &cb);
  }
  wsconn_flush(w, out);
  return !w->closed;
}
