#include "common/bytes/util/num.h"
#include "transport/packet/frame/frame/flowctl.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* QMux flow control (draft-ietf-quic-qmux-02 6, 12.2; RFC 9000 4,
 * 19.9-19.14). Data is never lost or retransmitted, so a credit raise is
 * sent once and never repeated. */

/* STREAM_DATA_BLOCKED plus DATA_BLOCKED: two types and three varints. */
#define QXCONN_BLK_MAX 32

/* The local stream counts are clamped (and advertised clamped) so the
 * peer's streams always fit in QXCONN_MAX_STREAMS. */
void qxconn_fc_init(qxconn* c) {
  c->local.initial_max_streams_bidi =
      u64_min(c->local.initial_max_streams_bidi, QXCONN_PEER_STREAMS_MAX);
  c->local.initial_max_streams_uni =
      u64_min(c->local.initial_max_streams_uni, QXCONN_PEER_STREAMS_MAX);
  c->rx_max_data = c->local.initial_max_data;
  c->peer_max[0] = c->local.initial_max_streams_bidi;
  c->peer_max[1] = c->local.initial_max_streams_uni;
}

void qxconn_fc_ready(qxconn* c) {
  c->tx_max_data = c->peer.initial_max_data;
  c->own_max[0]  = c->peer.initial_max_streams_bidi;
  c->own_max[1]  = c->peer.initial_max_streams_uni;
}

static int qxconn_fc_put(wired_obuf* f, usz n) {
  f->len += n;
  return n != 0;
}

/* Raise once half the window is used (shortcut: fixed window, no
 * auto-tuning; tune when a BDP above the window shows up). */
static int qxconn_due(u64 used, u64 max, u64 win) {
  return win && max - used <= win / 2;
}

static void qxconn_fc_conn(qxconn* c, wired_obuf* f) {
  u64        win = c->local.initial_max_data;
  data_frame d   = {c->rx_data + win};
  if (!qxconn_due(c->rx_data, c->rx_max_data, win)) {
    return;
  }
  if (qxconn_fc_put(f, max_data_encode(f->p + f->len, f->cap - f->len, &d))) {
    c->rx_max_data = d.value;
  }
}

/* Closed peer streams go back in batches of half the initial count. */
static int qxconn_streams_due(u64 freed, u64 init) {
  return freed && freed * 2 >= init;
}

static void qxconn_fc_streams(qxconn* c, int uni, wired_obuf* f) {
  const u64 init[2] = {
      c->local.initial_max_streams_bidi, c->local.initial_max_streams_uni};
  streams_frame m = {c->peer_max[uni] + c->peer_freed[uni], uni};
  if (!qxconn_streams_due(c->peer_freed[uni], init[uni])) {
    return;
  }
  if (qxconn_fc_put(
          f, max_streams_encode(f->p + f->len, f->cap - f->len, &m))) {
    c->peer_max[uni]   = m.max_streams;
    c->peer_freed[uni] = 0;
  }
}

/* A stream still receiving that the application does not hold (6). */
static int qxconn_rx_taking(const qxconn_strm* s) {
  return s->used && !s->held && !s->rx.known;
}

static int qxconn_fc_wants(const qxconn* c, const qxconn_strm* s) {
  return qxconn_rx_taking(s) &&
         qxconn_due(s->rx.highest, s->rx_max, qxconn_strm_win(c, s->id));
}

static void qxconn_fc_strm(qxconn* c, qxconn_strm* s, wired_obuf* f) {
  stream_data_frame m = {s->id, s->rx.highest + qxconn_strm_win(c, s->id)};
  if (!qxconn_fc_wants(c, s)) {
    return;
  }
  if (qxconn_fc_put(
          f, max_stream_data_encode(f->p + f->len, f->cap - f->len, &m))) {
    s->rx_max = m.value;
  }
}

static int qxconn_fc_room(const qxconn* c, const wired_obuf* out) {
  return c->started && c->st == QXCONN_ST_OPEN &&
         obuf_fits(out, QXCONN_FC_ROOM);
}

void qxconn_fc_flush(qxconn* c, wired_obuf* out) {
  u8         b[QXCONN_FC_MAX];
  wired_obuf f = obuf_of(b, sizeof b);
  if (!qxconn_fc_room(c, out)) {
    return;
  }
  qxconn_fc_conn(c, &f);
  qxconn_fc_streams(c, 0, &f);
  qxconn_fc_streams(c, 1, &f);
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    qxconn_fc_strm(c, &c->strm[i], &f);
  }
  qxconn_put_rec(c, out, &f);
}

static int qxconn_sblk_due(const qxconn_strm* s, usz n) {
  return s->tx_off + n > s->tx_max && s->tx_blk != s->tx_max + 1;
}

static int qxconn_cblk_due(const qxconn* c, usz n) {
  return c->tx_data + n > c->tx_max_data && c->tx_dblk != c->tx_max_data + 1;
}

static void qxconn_put_sblk(qxconn_strm* s, usz n, wired_obuf* f) {
  stream_data_frame m = {s->id, s->tx_max};
  if (!qxconn_sblk_due(s, n)) {
    return;
  }
  s->tx_blk = s->tx_max + 1;
  qxconn_fc_put(
      f, stream_data_blocked_encode(f->p + f->len, f->cap - f->len, &m));
}

static void qxconn_put_cblk(qxconn* c, usz n, wired_obuf* f) {
  data_frame d = {c->tx_max_data};
  if (!qxconn_cblk_due(c, n)) {
    return;
  }
  c->tx_dblk = c->tx_max_data + 1;
  qxconn_fc_put(f, data_blocked_encode(f->p + f->len, f->cap - f->len, &d));
}

/* shortcut: the once-per-limit marker is set even when out has no room,
 * so that BLOCKED is lost (it is advisory, RFC 9000 4.1 SHOULD). */
void qxconn_fc_blocked(qxconn* c, qxconn_strm* s, usz n, wired_obuf* out) {
  u8         b[QXCONN_BLK_MAX];
  wired_obuf f = obuf_of(b, sizeof b);
  qxconn_put_sblk(s, n, &f);
  qxconn_put_cblk(c, n, &f);
  qxconn_put_rec(c, out, &f);
}
