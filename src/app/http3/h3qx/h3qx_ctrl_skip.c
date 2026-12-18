#include "app/http3/core/h3/frame_permit.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "common/bytes/util/num.h"
#include "common/bytes/varint/varint.h"

/* HTTP/3 over QMux: the control stream after SETTINGS. Checked: the
 * frame type may appear there (RFC 9114 7.2); CANCEL_PUSH, GOAWAY and
 * MAX_PUSH_ID are buffered whole and carry exactly one varint (7.1);
 * CANCEL_PUSH is H3_ID_ERROR, a rising GOAWAY id (5.2) or a falling
 * MAX_PUSH_ID (7.2.7) too. Every other frame's payload -- a reserved
 * (grease) or extension frame larger than H3QX_CTRL_BUF included -- is
 * skipped unbuffered via a byte counter (h->ctrl_skip). */

/* RFC 9114 7.2: may this frame follow SETTINGS on the control stream?
 * DATA/HEADERS (7.2.1/7.2.2) may not; a 2nd SETTINGS (7.2.4) may not
 * (h3_settings_first); CANCEL_PUSH, GOAWAY, MAX_PUSH_ID and unknown
 * types pass. */
static int h3qx_ctrl_frame_ok(h3qx* h, u64 type) {
  if (type == H3_FRAME_SETTINGS) {
    return h3_settings_first(&h->ctrl_seq, type); /* 0: already done */
  }
  return h3_frame_on_stream(type, H3_STREAM_KIND_CONTROL) &&
         h3_frame_recv_ok(type);
}

/* One frame head (type + length varints) off the buffer front.
 * Returns the head's size, or 0 while it is still incomplete. */
static usz h3qx_ctrl_head(const h3qx* h, u64* type, u64* len) {
  usz tn = varint_decode(h->ctrl, h->ctrl_n, type);
  usz ln;
  if (!tn) {
    return 0;
  }
  ln = varint_decode(h->ctrl + tn, h->ctrl_n - tn, len);
  return ln ? tn + ln : 0;
}

/* Discard buffered bytes of the payload being skipped. */
static void h3qx_ctrl_eat(h3qx* h) {
  usz k = (usz)u64_min(h->ctrl_skip, h->ctrl_n);
  h3qx_ctrl_drop(h, k);
  h->ctrl_skip -= k;
}

static int h3qx_ctrl_close(qxconn* c, u64 code, wired_obuf* out) {
  qxconn_close(c, code, h3qx_none(), out);
  return 0;
}

/* RFC 9114 7.2.3: h3qx never sends PUSH_PROMISE, so every CANCEL_PUSH
 * names an unpromised push ID. */
static u64 h3qx_ctrl_on_cancel(h3qx* h, u64 id) {
  (void)h;
  (void)id;
  return H3_ID_ERROR;
}

/* RFC 9114 5.2: a GOAWAY id larger than an earlier one is H3_ID_ERROR. */
static u64 h3qx_ctrl_on_goaway(h3qx* h, u64 id) {
  h3_control_goaway(&h->ctrl_goaway, id);
  return H3_ID_ERROR * (u64)(h->ctrl_goaway.error != H3_ERR_NONE);
}

/* RFC 9114 7.2.7: a MAX_PUSH_ID smaller than an earlier one too. */
static u64 h3qx_ctrl_on_max_push(h3qx* h, u64 id) {
  return H3_ID_ERROR * (u64)!h3_push_set_max(&h->ctrl_push, id);
}

/* The one-varint frames (RFC 9114 7.2.3/7.2.6/7.2.7), by type. */
static u64 (*const h3qx_ctrl_id_fns[])(h3qx*, u64) = {
    [H3_FRAME_CANCEL_PUSH] = h3qx_ctrl_on_cancel,
    [H3_FRAME_GOAWAY]      = h3qx_ctrl_on_goaway,
    [H3_FRAME_MAX_PUSH_ID] = h3qx_ctrl_on_max_push};
#define H3QX_CTRL_ID_FNS_N \
  (sizeof h3qx_ctrl_id_fns / sizeof h3qx_ctrl_id_fns[0])

static int h3qx_ctrl_id_frame(u64 type) {
  return type < H3QX_CTRL_ID_FNS_N && h3qx_ctrl_id_fns[type];
}

/* The pump steps: closed, waiting for more bytes, one frame consumed. */
enum { H3QX_CTRL_CLOSED, H3QX_CTRL_WAIT, H3QX_CTRL_NEXT };

/* RFC 9114 7.1: a payload other than one varint is H3_FRAME_ERROR;
 * else the frame's own rule. 0 when the frame is acceptable. */
static u64 h3qx_ctrl_id_code(h3qx* h, u64 type, wired_span p) {
  u64 v;
  if (!h3_frame_one_varint(p, &v)) {
    return H3_FRAME_ERROR;
  }
  return h3qx_ctrl_id_fns[type](h, v);
}

static int h3qx_ctrl_id_whole(
    h3qx* h, qxconn* c, u64 type, usz hd, usz len, wired_obuf* out) {
  u64 e;
  if (h->ctrl_n < hd + len) {
    return H3QX_CTRL_WAIT;
  }
  e = h3qx_ctrl_id_code(h, type, wired_span_of(h->ctrl + hd, len));
  if (e) {
    return h3qx_ctrl_close(c, e, out);
  }
  h3qx_ctrl_drop(h, hd + len);
  return H3QX_CTRL_NEXT;
}

/* A varint is at most 8 bytes, so a longer payload fails unbuffered. */
static int h3qx_ctrl_id(
    h3qx* h, qxconn* c, u64 type, usz hd, u64 len, wired_obuf* out) {
  if (len > 8) {
    return h3qx_ctrl_close(c, H3_FRAME_ERROR, out);
  }
  return h3qx_ctrl_id_whole(h, c, type, hd, (usz)len, out);
}

static int h3qx_ctrl_body(
    h3qx* h, qxconn* c, u64 type, usz hd, u64 len, wired_obuf* out) {
  if (h3qx_ctrl_id_frame(type)) {
    return h3qx_ctrl_id(h, c, type, hd, len, out);
  }
  h3qx_ctrl_drop(h, hd);
  h->ctrl_skip = len;
  h3qx_ctrl_eat(h);
  return H3QX_CTRL_NEXT;
}

/* One frame off the buffer front. */
static int h3qx_ctrl_step(h3qx* h, qxconn* c, wired_obuf* out) {
  u64 type;
  u64 len;
  usz hd = h3qx_ctrl_head(h, &type, &len);
  if (!hd) {
    return H3QX_CTRL_WAIT;
  }
  if (!h3qx_ctrl_frame_ok(h, type)) {
    return h3qx_ctrl_close(c, H3_FRAME_UNEXPECTED, out);
  }
  return h3qx_ctrl_body(h, c, type, hd, len, out);
}

/* Parse frames off the buffer front; after the pump the buffer holds at
 * most one incomplete head plus an id frame's payload. Returns 0 once
 * closed. */
static int h3qx_ctrl_pump(h3qx* h, qxconn* c, wired_obuf* out) {
  int r;
  while ((r = h3qx_ctrl_step(h, c, out)) == H3QX_CTRL_NEXT) {
  }
  return r;
}

/* Incoming bytes of the payload being skipped: discarded unbuffered. */
static wired_span h3qx_ctrl_unskipped(h3qx* h, wired_span d) {
  usz k = (usz)u64_min(h->ctrl_skip, d.n);
  h->ctrl_skip -= k;
  return wired_span_of(d.p + k, d.n - k);
}

static int h3qx_ctrl_feed_more(
    h3qx* h, qxconn* c, wired_span d, wired_obuf* out) {
  while (d.n) {
    usz k;
    d = h3qx_ctrl_unskipped(h, d);
    k = (usz)u64_min(d.n, sizeof h->ctrl - h->ctrl_n);
    h3qx_ctrl_take(h, wired_span_of(d.p, k));
    d = wired_span_of(d.p + k, d.n - k);
    if (!h3qx_ctrl_pump(h, c, out)) {
      return 0;
    }
  }
  return 1;
}

/* The pump leaves under a head and a varint buffered, so a record's
 * bytes always drain. */
int h3qx_ctrl_feed(h3qx* h, qxconn* c, wired_span d, wired_obuf* out) {
  return h3qx_ctrl_pump(h, c, out) && h3qx_ctrl_feed_more(h, c, d, out);
}
