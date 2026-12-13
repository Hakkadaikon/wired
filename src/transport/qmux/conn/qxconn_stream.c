#include "common/bytes/util/bytes.h"
#include "common/diag/error/error.h"
#include "transport/qmux/conn/qxconn_impl.h"
#include "transport/stream/data/stream/stream_id.h"
#include "transport/stream/data/stream/stream_role.h"

/* QMux streams: the slot table and the stream a received frame names
 * (draft-ietf-quic-qmux-02 4.1; RFC 9000 2.1, 3.2, 19.8). */

static int qxconn_ours(const qxconn* c, u64 id) {
  return (id & STREAM_INITIATOR_BIT) == (u64)c->is_server;
}

/* 0 peer bidi, 1 peer uni, 2 our bidi, 3 our uni. */
static usz qxconn_skind(const qxconn* c, u64 id) {
  return (usz)qxconn_ours(c, id) << 1 | (usz)stream_is_uni(id);
}

u64 qxconn_strm_win(const qxconn* c, u64 id) {
  const u64 w[4] = {
      c->local.initial_max_stream_data_bidi_remote,
      c->local.initial_max_stream_data_uni,
      c->local.initial_max_stream_data_bidi_local, 0};
  return w[qxconn_skind(c, id)];
}

/* RFC 9000 18.2: the peer's limit on what we send on stream id. */
static u64 qxconn_strm_credit(const qxconn* c, u64 id) {
  const u64 w[4] = {
      c->peer.initial_max_stream_data_bidi_local, 0,
      c->peer.initial_max_stream_data_bidi_remote,
      c->peer.initial_max_stream_data_uni};
  return w[qxconn_skind(c, id)];
}

static int qxconn_strm_is(const qxconn_strm* s, u64 id) {
  return s->used && s->id == id;
}

qxconn_strm* qxconn_strm_find(qxconn* c, u64 id) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    if (qxconn_strm_is(&c->strm[i], id)) {
      return &c->strm[i];
    }
  }
  return 0;
}

static qxconn_strm* qxconn_strm_slot(qxconn* c) {
  for (usz i = 0; i < QXCONN_MAX_STREAMS; i++) {
    if (!c->strm[i].used) {
      return &c->strm[i];
    }
  }
  return 0;
}

/* A part this side never uses starts finished. */
qxconn_strm* qxconn_strm_new(qxconn* c, u64 id) {
  qxconn_strm* s = qxconn_strm_slot(c);
  if (!s) {
    return 0;
  }
  bytes_memset(s, 0, sizeof *s);
  s->used     = 1;
  s->id       = id;
  s->rx_max   = qxconn_strm_win(c, id);
  s->tx_max   = qxconn_strm_credit(c, id);
  s->tx_done  = !stream_can_send(!c->is_server, id);
  s->rx.known = !stream_can_receive(!c->is_server, id);
  return s;
}

/* A reset still delivering up to its Reliable Size keeps its slot. */
static int qxconn_rx_done(const qxconn_strm* s) {
  return s->rx.known && !s->rx_wait;
}

static int qxconn_strm_done(const qxconn_strm* s) {
  return s->used && qxconn_rx_done(s) && s->tx_done;
}

void qxconn_strm_gc(qxconn* c, qxconn_strm* s) {
  if (!qxconn_strm_done(s)) {
    return;
  }
  s->used = 0;
  c->peer_freed[stream_is_uni(s->id)] += !qxconn_ours(c, s->id);
  c->own_live -= (u64)qxconn_ours(c, s->id);
}

/* Opening peer stream idx opens every lower one (RFC 9000 3.2).
 * No free slot is INTERNAL_ERROR: unreachable for a peer within its limit,
 * since qxconn_open leaves the peer's share of the table free. */
static qxconn_strm* qxconn_peer_upto(qxconn* c, int uni, u64 idx, u64 type) {
  qxconn_strm* s = 0;
  for (u64 i = c->peer_next[uni]; i <= idx; i++) {
    s = qxconn_strm_new(c, stream_id(!c->is_server, uni, i));
    if (!s) {
      qxconn_fail(c, ERR_INTERNAL_ERROR, type);
      return 0;
    }
  }
  c->peer_next[uni] = idx + 1;
  return s;
}

/* Below peer_next and not in the table: closed, the frame is ignored. */
static qxconn_strm* qxconn_peer_open(qxconn* c, u64 id, u64 type) {
  int uni = stream_is_uni(id);
  u64 idx = id >> 2;
  if (idx < c->peer_next[uni]) {
    return 0;
  }
  if (idx >= c->peer_max[uni]) {
    qxconn_fail(c, ERR_STREAM_LIMIT_ERROR, type);
    return 0;
  }
  return qxconn_peer_upto(c, uni, idx, type);
}

static qxconn_strm* qxconn_own_absent(qxconn* c, u64 id, u64 type) {
  if ((id >> 2) >= c->own_next[stream_is_uni(id)]) {
    qxconn_fail(c, ERR_STREAM_STATE_ERROR, type);
  }
  return 0;
}

static int (*const qxconn_can[2])(int, u64) = {
    stream_can_receive,
    stream_can_send,
};

static qxconn_strm* (*const qxconn_absent[2])(qxconn*, u64, u64) = {
    qxconn_peer_open,
    qxconn_own_absent,
};

qxconn_strm* qxconn_strm_rx(qxconn* c, u64 id, int send, u64 type) {
  qxconn_strm* s;
  if (!qxconn_can[send](!c->is_server, id)) {
    qxconn_fail(c, ERR_STREAM_STATE_ERROR, type);
    return 0;
  }
  s = qxconn_strm_find(c, id);
  return s ? s : qxconn_absent[qxconn_ours(c, id)](c, id, type);
}
