#include "app/http3/core/h3/stream_type.h"
#include "app/http3/h3qx/h3qx_impl.h"
#include "common/bytes/util/num.h"
#include "common/bytes/varint/varint.h"

/* HTTP/3 over QMux: the peer's control stream -- SETTINGS first and only
 * once, never closed, only one stream (RFC 9114 6.2.1, 7.2.4). Frames
 * after SETTINGS go through h3qx_ctrl_feed (h3qx_ctrl_skip.c). */

/* A first control frame whose type is not SETTINGS (RFC 9114 6.2.1):
 * known from its type alone, whatever its length. */
static int h3qx_ctrl_bad_first(const h3qx* h) {
  u64 type;
  usz used;
  u64 ft = H3_FRAME_SETTINGS;
  if (!h3_stream_type_parse(wired_span_of(h->ctrl, h->ctrl_n), &type, &used)) {
    return 0;
  }
  return varint_decode(h->ctrl + used, h->ctrl_n - used, &ft) != 0 &&
         ft != H3_FRAME_SETTINGS;
}

/* No SETTINGS yet: a non-SETTINGS first frame or end-of-stream is
 * H3_MISSING_SETTINGS; an unfinished first frame waits for more bytes.
 * Returns 1 when it closed. */
static int h3qx_ctrl_missing(h3qx* h, qxconn* c, int fin, wired_obuf* out) {
  int miss = h3qx_ctrl_bad_first(h) || fin;
  if (miss) {
    qxconn_close(c, H3_MISSING_SETTINGS, h3qx_none(), out);
  }
  return miss;
}

/* Consume the validated stream type + first SETTINGS frame and latch
 * settings_done (h3_settings_first, RFC 9114 7.2.4). */
static void h3qx_ctrl_accept(h3qx* h) {
  u64      type;
  usz      tused;
  usz      fused;
  h3_frame f;
  h3_stream_type_parse(wired_span_of(h->ctrl, h->ctrl_n), &type, &tused);
  fused = h3_frame_get(wired_span_of(h->ctrl + tused, h->ctrl_n - tused), &f);
  h3_settings_first(&h->ctrl_seq, f.type);
  h3qx_wt_settings(h, wired_span_of(f.payload, (usz)f.payload_len));
  h3qx_ctrl_drop(h, tused + fused);
}

/* RFC 9114 6.2.1: the control stream never ends. */
static void h3qx_ctrl_fin(qxconn* c, int fin, wired_obuf* out) {
  if (fin) {
    qxconn_close(c, H3_CLOSED_CRITICAL_STREAM, h3qx_none(), out);
  }
}

/* No valid SETTINGS in the head buffer yet. Bytes left over after a
 * SETTINGS type mean the first frame -- the one frame we must parse
 * whole -- cannot fit: H3_EXCESSIVE_LOAD (RFC 9114 7.2.4). */
static void h3qx_ctrl_nosettings(
    h3qx* h, qxconn* c, wired_span d, int fin, wired_obuf* out) {
  if (!h3qx_ctrl_missing(h, c, fin, out) && d.n) {
    qxconn_close(c, H3_EXCESSIVE_LOAD, h3qx_none(), out);
  }
}

static void h3qx_ctrl_start(
    h3qx* h, qxconn* c, wired_span d, int fin, wired_obuf* out) {
  usz k = (usz)u64_min(d.n, sizeof h->ctrl - h->ctrl_n);
  h3qx_ctrl_take(h, wired_span_of(d.p, k));
  d = wired_span_of(d.p + k, d.n - k);
  if (!h3conn_peer_settings_ok(h->ctrl, h->ctrl_n)) {
    h3qx_ctrl_nosettings(h, c, d, fin, out);
    return;
  }
  h3qx_ctrl_accept(h);
  if (h3qx_ctrl_feed(h, c, d, out)) {
    h3qx_ctrl_fin(c, fin, out);
  }
}

void h3qx_ctrl_data(
    h3qx* h, qxconn* c, wired_span d, int fin, wired_obuf* out) {
  if (!h->ctrl_seq.settings_done) {
    h3qx_ctrl_start(h, c, d, fin, out);
    return;
  }
  if (h3qx_ctrl_feed(h, c, d, out)) {
    h3qx_ctrl_fin(c, fin, out);
  }
}

void h3qx_ctrl_new(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out) {
  if (h->ctrl_known) { /* RFC 9114 6.2.1: only one control stream */
    qxconn_close(c, H3_STREAM_CREATION_ERROR, h3qx_none(), out);
    return;
  }
  h->ctrl_known = 1;
  h->ctrl_sid   = sid;
  h3qx_ctrl_data(h, c, d, fin, out);
}
