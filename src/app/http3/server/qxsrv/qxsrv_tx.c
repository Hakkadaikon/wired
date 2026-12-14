#include "app/http3/server/qxsrv/qxsrv_impl.h"

/* The slot's ciphertext ring (draft-ietf-quic-qmux-02 3, 7.1): ops stage
 * QMux records, which are sealed into TLS records in the ring and written
 * to the socket; a written record end restarts the idle timer. */

/* TLS bytes n plaintext bytes add: a record per TLSREC_PLAIN_MAX, a
 * partial one and a KeyUpdate (RFC 9846 5.5), with slack. */
static usz qxsrv_ovh(usz n) {
  return QXSRV_TLS_OVH * (n / TLSREC_PLAIN_MAX + 3);
}

static usz qxsrv_fit(usz free) {
  usz o = qxsrv_ovh(free);
  return free > o ? free - o : 0;
}

/* Ring bytes n plaintext bytes take sealed. Over WebSocket a record's
 * Size becomes a frame header at most half the record longer (a 1-byte
 * record gains 1 byte, a 126-byte one 2), draft-lcurley-qmux-websocket-01
 * 4. */
static usz qxsrv_wire(const qxsrv_conn* c, usz n) {
  usz m = n + (usz)c->ws * (n / 2);
  return m + qxsrv_ovh(m);
}

usz qxsrv_tx_free(const qxsrv_conn* c) {
  return QXSRV_TX_BUF - qxsrv_tx_queued(c) - c->tx_resv;
}

wired_obuf qxsrv_tx_room(qxsrv_conn* c) {
  usz q = qxsrv_tx_queued(c);
  if (c->tx_off) {
    bytes_move_down(c->tx, c->tx + c->tx_off, q);
    c->tx_off = 0;
  }
  return obuf_of(c->tx + q, QXSRV_TX_BUF - q);
}

static void qxsrv_rec_push(qxsrv_conn* c) {
  c->rec_end[(c->rec_head + c->rec_n) % QXSRV_REC_ENDS] = c->tx_total;
  if (c->rec_n < QXSRV_REC_ENDS) {
    c->rec_n++;
    return;
  }
  c->rec_head = (c->rec_head + 1) % QXSRV_REC_ENDS; /* the oldest went */
}

static int qxsrv_rec_done(const qxsrv_conn* c) {
  return c->rec_n && c->rec_end[c->rec_head] <= c->tx_sent;
}

/* 7.1: a record completely written restarts the idle timer. An end is
 * where a sealed TLS record ends: every op's last record ends there, and
 * an earlier end only restarts the timer on bytes drained sooner. */
static void qxsrv_rec_pop(qxsrv_conn* c) {
  int done = 0;
  while (qxsrv_rec_done(c)) {
    c->rec_head = (c->rec_head + 1) % QXSRV_REC_ENDS;
    c->rec_n--;
    done = 1;
  }
  if (done) {
    qxconn_on_written(&c->qx, c->now_ms);
  }
}

static int qxsrv_seal_one(qxsrv_conn* c, wired_span pt) {
  wired_obuf o = qxsrv_tx_room(c);
  usz        n = tlss_seal(&c->tls, pt, &o);
  c->tx_total += n;
  qxsrv_rec_push(c);
  return n != 0;
}

void qxsrv_seal(qxsrv_conn* c, const wired_obuf* pt) {
  usz off = 0;
  while (off < pt->len && !c->gone) {
    usz k   = (usz)u64_min(pt->len - off, TLSREC_PLAIN_MAX);
    c->gone = !qxsrv_seal_one(c, wired_span_of(pt->p + off, k));
    off += k;
  }
}

/* An op's out buffer over b (at most cap bytes), cut so its sealed form
 * fits beside the ring bytes earlier open ops reserved. */
usz qxsrv_op_room(const qxsrv_conn* c) {
  usz f = qxsrv_fit(qxsrv_tx_free(c));
  return c->ws ? f / 3 * 2 : f; /* n + n / 2 <= f */
}

static wired_obuf qxsrv_op(qxsrv_conn* c, u8* b, usz cap) {
  usz n = (usz)u64_min(cap, qxsrv_op_room(c));
  c->tx_resv += qxsrv_wire(c, n);
  return obuf_of(b, n);
}

static void qxsrv_op_end(qxsrv_conn* c, const wired_obuf* o) {
  c->tx_resv -= qxsrv_wire(c, o->cap);
  if (c->ws) {
    qxsrv_ws_seal(c, o);
    return;
  }
  qxsrv_seal(c, o);
}

/* Control ops (start, a received record, a tick, an error) never run
 * inside another op's callback, so the slot's ctl buffer is never shared. */
wired_obuf qxsrv_ctl(qxsrv_conn* c) {
  return qxsrv_op(c, c->ctl, sizeof c->ctl);
}

void qxsrv_ctl_end(qxsrv_conn* c, const wired_obuf* o) { qxsrv_op_end(c, o); }

/* The one plaintext staging buffer (QXSRV_PT_BUF) and its cursor, the
 * only mutable process-wide state: qxsrv runs on srvrun's poll thread
 * alone (one TCP side per process; srvthreads must not run qxsrv on
 * several threads), so ops are serialized, and an op an application
 * starts inside another op's callback stages after the outer op's bytes. */
static struct {
  u8  b[QXSRV_PT_BUF];
  usz used;
} qxsrv_pt_buf;

wired_obuf qxsrv_pt(qxsrv_conn* c) {
  wired_obuf o = qxsrv_op(
      c, qxsrv_pt_buf.b + qxsrv_pt_buf.used, QXSRV_PT_BUF - qxsrv_pt_buf.used);
  qxsrv_pt_buf.used += o.cap;
  return o;
}

void qxsrv_pt_end(qxsrv_conn* c, const wired_obuf* o) {
  qxsrv_pt_buf.used -= o->cap;
  qxsrv_op_end(c, o);
}

static void qxsrv_sent(qxsrv_conn* c, i64 n) {
  if (n < 0) {
    c->gone |= n != -WIRED_EAGAIN;
    return;
  }
  c->tx_off += (usz)n;
  c->tx_sent += (u64)n;
  qxsrv_rec_pop(c);
}

/* One send per step (MSG_NOSIGNAL: a reset peer raises no SIGPIPE); the
 * rest waits for POLLOUT. */
void qxsrv_flush(qxsrv_conn* c) {
  usz q = qxsrv_tx_queued(c);
  if (q) {
    qxsrv_sent(c, tcpc_send(c->fd, wired_span_of(c->tx + c->tx_off, q)));
  }
}
