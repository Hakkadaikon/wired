#include "app/http3/h3qx/h3qx_impl.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "app/rawquic/rawq.h"
#include "common/bytes/varint/varint.h"

/* WebTransport over HTTP/3 over QMux, the session's streams
 * (draft-ietf-webtrans-http3-17 4): peer streams opened with the stream
 * signal go to wt_on_stream_data with the signal stripped, as srvloop
 * does on QUIC, and resets are reported. Datagrams and the session's
 * end: h3qx_wt_end.c. */

int h3qx_wt_live(const h3qx* h) {
  return h->wt_known && h->wt_sess->state == WIRED_WT_ESTABLISHED;
}

static int h3qx_wt_is(const h3qx_wt_strm* s, u64 sid) {
  return s->used && s->sid == sid;
}

static h3qx_wt_strm* h3qx_wt_find(h3qx* h, u64 sid) {
  for (usz i = 0; i < H3QX_WT_SIDS; i++) {
    if (h3qx_wt_is(&h->wt_strm[i], sid)) {
      return &h->wt_strm[i];
    }
  }
  return 0;
}

static h3qx_wt_strm* h3qx_wt_claim(h3qx* h, u64 sid) {
  for (usz i = 0; i < H3QX_WT_SIDS; i++) {
    if (!h->wt_strm[i].used) {
      h->wt_strm[i] = (h3qx_wt_strm){.sid = sid, .used = 1};
      return &h->wt_strm[i];
    }
  }
  return 0;
}

/* The signal header's length (type varint + session id varint), 0 when
 * d does not hold both. */
static usz h3qx_wt_head(wired_span d) {
  usz off = 0;
  u64 v   = 0;
  int ok  = varint_take(d, &off, &v) && varint_take(d, &off, &v);
  return ok ? off : 0;
}

static int h3qx_wt_signal(rawq_route_kind k) {
  return k == RAWQ_ROUTE_WT_BIDI || k == RAWQ_ROUTE_WT_UNI;
}

/* Only a stream's first bytes (receive offset 0) are classified: a later
 * chunk that starts like a signal stays HTTP/3, whether its request holds
 * a slot or was refused one. */
static int h3qx_wt_first(qxconn* c, u64 sid, wired_span d) {
  return qxconn_rx_bytes(c, sid) == d.n;
}

static int h3qx_wt_opens(qxconn* c, u64 sid, wired_span d) {
  return h3qx_wt_first(c, sid, d) && h3qx_wt_signal(rawq_route(0, sid, d));
}

/* d opens a WebTransport stream (rawq_route, -17 4.2/4.3): its signal
 * header's length, else 0. shortcut: the session id is not checked (one
 * session per connection), and a header split across records is not
 * recognized; check both when sessions multiply. */
static usz h3qx_wt_sig(qxconn* c, u64 sid, wired_span d) {
  return h3qx_wt_opens(c, sid, d) ? h3qx_wt_head(d) : 0;
}

/* sid's slot; a new stream claims one, its header cut off *d. */
static h3qx_wt_strm* h3qx_wt_at(h3qx* h, qxconn* c, u64 sid, wired_span* d) {
  h3qx_wt_strm* s = h3qx_wt_find(h, sid);
  usz           n;
  if (s) {
    return s;
  }
  n  = h3qx_wt_sig(c, sid, *d);
  *d = wired_span_of(d->p + n, d->n - n);
  return n ? h3qx_wt_claim(h, sid) : 0;
}

static void h3qx_wt_tell(h3qx* h, u64 sid, wired_span d, int fin) {
  const srvrun_cfg* cfg = h->wtcfg;
  if (cfg->wt_on_stream_data) {
    cfg->wt_on_stream_data(cfg->wt_stream_data_ctx, h->wt_sess, sid, d, fin);
  }
}

static int h3qx_wt_route(h3qx* h, qxconn* c, u64 sid, wired_span d, int fin) {
  h3qx_wt_strm* s = h3qx_wt_at(h, c, sid, &d);
  if (!s) {
    return 0;
  }
  s->used = (u8)!fin; /* the slot recycles with the stream */
  h3qx_wt_tell(h, sid, d, fin);
  return 1;
}

/* -17 4.3: HTTP/3 never opens a server bidi stream, so every byte on one
 * is the session's (the reply side of wired_server_wt_open_bidi*). */
static int h3qx_wt_flow(h3qx* h, qxconn* c, u64 sid, wired_span d, int fin) {
  if ((sid & 3) == 1) {
    h3qx_wt_tell(h, sid, d, fin);
    return 1;
  }
  return h3qx_wt_route(h, c, sid, d, fin);
}

/* -17 6: ending the CONNECT stream ends the session; with one session
 * per connection the connection closes (h3qx_wt_close tells the app).
 * shortcut: capsules on it are skipped: CLOSE_WEBTRANSPORT_SESSION's
 * code and reason (the FIN that follows it ends the session), and
 * WT_DRAIN_SESSION, so wt_on_session_draining never fires on h3qx;
 * parse them (wtcapsule) when an app needs the reason or the drain. */
static void h3qx_wt_connect_data(qxconn* c, int fin, wired_obuf* out) {
  if (fin) {
    qxconn_close(c, H3_NO_ERROR, h3qx_none(), out);
  }
}

/* shortcut: a WT stream that arrives before its session is established
 * is handled as HTTP/3 (a uni one ignored, a bidi one a malformed
 * request), not buffered (-17 4.6); buffer it if a client races its
 * streams ahead of the 200. */
/* The CONNECT stream, from the moment its 200 is held (h3qx_wt_end.c). */
static int h3qx_wt_is_connect_sid(const h3qx* h, u64 sid) {
  return h->wt_known && sid == h->wt_sid;
}

int h3qx_wt_stream(
    h3qx* h, qxconn* c, u64 sid, wired_span d, int fin, wired_obuf* out) {
  if (h3qx_wt_is_connect_sid(h, sid)) {
    h3qx_wt_connect_data(c, fin, out);
    return 1;
  }
  if (!h3qx_wt_live(h)) {
    return 0;
  }
  return h3qx_wt_flow(h, c, sid, d, fin);
}

/* RESET_STREAM / STOP_SENDING codes in the WebTransport range map back
 * to the application's (-17 4.4), as srvrun does for WT over QUIC. */
static void h3qx_wt_tell_reset(h3qx* h, u64 sid, u64 code) {
  const srvrun_cfg* cfg = h->wtcfg;
  u32               app = 0;
  int               map = rawq_reset_code_in(0, code, &app);
  if (cfg->wt_on_stream_reset) {
    cfg->wt_on_stream_reset(
        cfg->wt_stream_reset_ctx, h->wt_sess, sid, map, app);
  }
}

/* A server stream of the session: every bidi one (HTTP/3 opens none),
 * a uni one opened after our QPACK decoder stream. */
static int h3qx_wt_ours(const h3qx* h, u64 sid) {
  return (sid & 3) == 1 || ((sid & 3) == 3 && sid > h->dec_sid);
}

/* A peer WebTransport stream or one of ours. RESET_STREAM frees a peer
 * stream's slot; STOP_SENDING keeps it, its receive side still open (as
 * srvrun_deliver_one_wt_reset frees no slot on QUIC). */
static int h3qx_wt_owns_sid(h3qx* h, u64 sid, int stop) {
  h3qx_wt_strm* s = h3qx_wt_find(h, sid);
  if (s) {
    s->used = (u8)stop;
    return 1;
  }
  return h3qx_wt_ours(h, sid);
}

static int h3qx_wt_reset_strm(h3qx* h, u64 sid, u64 code, int stop) {
  if (!h3qx_wt_owns_sid(h, sid, stop)) {
    return 0;
  }
  h3qx_wt_tell_reset(h, sid, code);
  return 1;
}

/* The CONNECT stream reset or stopped ends the session, held 200 or
 * live (as h3qx_wt_stream treats its FIN). */
int h3qx_wt_reset(
    h3qx* h, qxconn* c, u64 sid, u64 code, int stop, wired_obuf* out) {
  if (h3qx_wt_is_connect_sid(h, sid)) {
    h3qx_wt_connect_data(c, 1, out);
    return 1;
  }
  if (!h3qx_wt_live(h)) {
    return 0;
  }
  return h3qx_wt_reset_strm(h, sid, code, stop);
}
