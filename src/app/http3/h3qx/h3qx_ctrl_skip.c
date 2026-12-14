#include "app/http3/core/h3/frame_permit.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "common/bytes/util/num.h"
#include "common/bytes/varint/varint.h"

/* HTTP/3 over QMux: the control stream after SETTINGS. Every later
 * frame we receive is ignored (RFC 9114 7.2.6-7.2.8), so only frame
 * heads are buffered and parsed; a payload of any length -- a reserved
 * (grease) or extension frame larger than H3QX_CTRL_BUF included -- is
 * skipped unbuffered via a byte counter (h->ctrl_skip). */

/* RFC 9114 7.2: may this frame follow SETTINGS on the control stream?
 * DATA/HEADERS (7.2.1/7.2.2) may not; a 2nd SETTINGS (7.2.4) may not
 * (h3_settings_first); GOAWAY, MAX_PUSH_ID and unknown types pass. */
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

/* Parse frame heads off the buffer front; after the pump the buffer
 * holds at most one incomplete head. Returns 0 once closed. */
static int h3qx_ctrl_pump(h3qx* h, qxconn* c, wired_obuf* out) {
  u64 type;
  u64 len;
  usz hd;
  while ((hd = h3qx_ctrl_head(h, &type, &len)) != 0) {
    if (!h3qx_ctrl_frame_ok(h, type)) {
      qxconn_close(c, H3_FRAME_UNEXPECTED, h3qx_none(), out);
      return 0;
    }
    h3qx_ctrl_drop(h, hd);
    h->ctrl_skip = len;
    h3qx_ctrl_eat(h);
  }
  return 1;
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

/* The pump leaves under a head's worth buffered, so a record's bytes
 * always drain. */
int h3qx_ctrl_feed(h3qx* h, qxconn* c, wired_span d, wired_obuf* out) {
  return h3qx_ctrl_pump(h, c, out) && h3qx_ctrl_feed_more(h, c, d, out);
}
