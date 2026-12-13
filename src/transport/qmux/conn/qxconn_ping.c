#include "common/diag/error/error.h"
#include "transport/qmux/conn/qxconn_impl.h"

/* QX_PING (draft-ietf-quic-qmux-02 4.3). */

/* A QX_PING type, then a sequence number of up to 8 bytes. */
#define QXCONN_PING_MAX 16

static int qxconn_put_ping(
    const qxconn* c, wired_obuf* out, int resp, u64 seq) {
  u8         b[QXCONN_PING_MAX];
  wired_obuf f = obuf_of(b, sizeof b);
  qxping_put(&f, resp, seq);
  return qxconn_put_rec(c, out, &f);
}

int qxconn_ping(qxconn* c, wired_obuf* out) {
  if (c->st != QXCONN_ST_OPEN || !qxconn_put_ping(c, out, 0, c->ping_tx_next)) {
    return 0;
  }
  c->ping_tx_next++;
  return 1;
}

/* Requests must strictly increase; 12.2 caps their rate. */
static int qxconn_req_ok(qxconn* c, u64 seq, u64 now) {
  return seq >= c->ping_rx_next && qxmon_ping(&c->mon, now);
}

static void qxconn_ping_req(qxconn* c, u64 seq, u64 now) {
  if (!qxconn_req_ok(c, seq, now)) {
    qxconn_fail(c, ERR_PROTOCOL_VIOLATION, QXFR_TYPE_PING_REQ);
    return;
  }
  c->ping_rx_next = seq + 1;
  c->ping_resp    = seq;
  c->resp_pending = 1;
}

/* A response above the largest request sent (or with none sent). */
static void qxconn_ping_resp(qxconn* c, u64 seq, u64 now) {
  (void)now;
  if (seq >= c->ping_tx_next) {
    qxconn_fail(c, ERR_PROTOCOL_VIOLATION, QXFR_TYPE_PING_RESP);
  }
}

static void (*const qxconn_ping_in[2])(qxconn*, u64, u64) = {
    qxconn_ping_req,
    qxconn_ping_resp,
};

void qxconn_rx_ping(qxconn_rx* r) {
  int resp = 0;
  u64 seq  = 0;
  if (!qxping_get(r->rec, &r->off, &resp, &seq)) {
    qxconn_fail(r->c, ERR_FRAME_ENCODING_ERROR, r->type);
    return;
  }
  qxconn_ping_in[resp](r->c, seq, r->now);
}

static int qxconn_resp_due(const qxconn* c) {
  return c->resp_pending && c->st == QXCONN_ST_OPEN;
}

/* Several requests in one record get one response with the largest. */
void qxconn_flush_ping(qxconn* c, wired_obuf* out) {
  if (!qxconn_resp_due(c)) {
    return;
  }
  c->resp_pending = 0;
  qxconn_put_ping(c, out, 1, c->ping_resp);
}
