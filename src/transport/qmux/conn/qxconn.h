#ifndef TRANSPORT_QMUX_CONN_QXCONN_H
#define TRANSPORT_QMUX_CONN_QXCONN_H

/* QMux connection engine (draft-ietf-quic-qmux-02 4.2, 4.3, 7): the
 * lifecycle from the first QX_TRANSPORT_PARAMETERS to the close. Pure:
 * frames of complete records in, whole records out, time passed in. */

#include "common/bytes/span/span.h"
#include "transport/qmux/frame/qxfr.h"
#include "transport/qmux/mon/qxmon.h"
#include "transport/qmux/tp/qxtp.h"

/* Scratch for one control record's frames: the QX_TRANSPORT_PARAMETERS
 * frame (8 + 2 + at most 128 parameter bytes) or a CONNECTION_CLOSE
 * (1 + 8 + 8 + 2 header bytes, so a reason up to 237 bytes). */
#define QXCONN_CTRL_MAX 256
/* Longest CONNECTION_CLOSE reason sent; qxconn_close truncates to it. */
#define QXCONN_REASON_MAX (QXCONN_CTRL_MAX - 19)

/* Application callbacks; every member must be set. ctx is the qxconn_init
 * ctx. Spans are valid only during the call. */
typedef struct {
  void (*on_stream)(void* ctx, u64 sid, wired_span data, int fin);
  void (*on_reset)(void* ctx, u64 sid, u64 code);
  void (*on_stop)(void* ctx, u64 sid, u64 code);
  void (*on_datagram)(void* ctx, wired_span data);
  /* The peer's transport parameters were accepted. */
  void (*on_ready)(void* ctx);
  /* The connection ended; called once, with a QXCONN_CAUSE_*. */
  void (*on_close)(void* ctx, int cause, u64 code, wired_span reason);
} qxconn_ev;

/* Why the connection ended. */
enum {
  QXCONN_CAUSE_IDLE = 1,   /* idle timeout (7.1) */
  QXCONN_CAUSE_PEER_CLOSE, /* peer CONNECTION_CLOSE (7.3) */
  QXCONN_CAUSE_ERROR,      /* we closed on a protocol error */
  QXCONN_CAUSE_LOCAL,      /* qxconn_close */
  QXCONN_CAUSE_ABRUPT      /* underlying transport lost (7.4) */
};

/* Connection states. */
enum {
  QXCONN_ST_WAIT_TP = 0, /* peer QX_TRANSPORT_PARAMETERS not yet seen */
  QXCONN_ST_OPEN,
  QXCONN_ST_CLOSING, /* CONNECTION_CLOSE sent or received: discard input */
  QXCONN_ST_CLOSED
};

/* Connection state; set up with qxconn_init. */
typedef struct {
  qxtp             local;
  qxtp             peer;
  qxfr_ext         ext;
  qxmon            mon;
  const qxconn_ev* ev;
  void*            ctx;
  u64              start_ms;
  u64              last_ms; /* last record fully received or written */
  u64              tp_timeout_ms;
  u64              idle_ms;      /* effective idle timeout, 0 = none */
  u64              ping_tx_next; /* next request seq we send */
  u64              ping_rx_next; /* lowest request seq the peer may send */
  u64              ping_resp;    /* largest request seq to answer */
  u64              err;          /* transport error found in a record */
  u64              err_type;     /* frame type that caused err */
  int              st;
  int              is_server;
  int              ws;
  int              started;
  int              resp_pending;
  int              failed;
} qxconn;

/* Reset c. local is copied; ev and ctx must outlive c. The peer must send
 * its QX_TRANSPORT_PARAMETERS within tp_timeout_ms of now_ms (0 = no
 * timeout). */
void qxconn_init(
    qxconn*          c,
    int              is_server,
    const qxtp*      local,
    const qxconn_ev* ev,
    void*            ctx,
    u64              now_ms,
    u64              tp_timeout_ms);

/* Write the first record, carrying only QX_TRANSPORT_PARAMETERS (4.2).
 * Returns 1, or 0 when already started or out has no room. Until it
 * succeeds nothing else is written: closes, PING responses and pings are
 * refused (a close then happens without a CONNECTION_CLOSE on the wire). */
int qxconn_start(qxconn* c, wired_obuf* out);

/* Process the Frames of one complete record. Size-0 records never reach
 * here (qxrec does not report them): the driver must count qxrec_rx.empty
 * into qxmon_record (12.2) itself. Returns 1 while open (or
 * waiting for the peer's parameters), 0 once closing or closed; out may
 * then hold one CONNECTION_CLOSE record. */
int qxconn_on_record(qxconn* c, wired_span frames, wired_obuf* out, u64 now_ms);

/* A record was completely written: restarts the idle timer (7.1). */
void qxconn_on_written(qxconn* c, u64 now_ms);

/* Fire timers. Idle for longer than the idle timeout closes without
 * writing a frame (7.2, cause IDLE); a missing peer QX_TRANSPORT_PARAMETERS
 * past its timeout closes with PROTOCOL_VIOLATION. Returns 1 while open, else
 * 0. */
int qxconn_tick(qxconn* c, wired_obuf* out, u64 now_ms);

/* Close with an application CONNECTION_CLOSE (0x1d, RFC 9000 19.19).
 * A reason longer than QXCONN_REASON_MAX is truncated. Returns 1, or 0
 * when not started, already closing or out has no room. */
int qxconn_close(qxconn* c, u64 app_code, wired_span reason, wired_obuf* out);

/* The underlying transport is gone (7.4): close without output. */
void qxconn_abort(qxconn* c);

/* Write a QX_PING request with the next sequence number (4.3). Returns 1,
 * or 0 when not open or out has no room. */
int qxconn_ping(qxconn* c, wired_obuf* out);

/* Effective idle timeout in ms: the smaller non-zero max_idle_timeout of
 * both sides, 0 for none (RFC 9000 10.1). */
u64 qxconn_idle_ms(const qxconn* c);

/* A QXCONN_ST_* value. */
int qxconn_state(const qxconn* c);

/* QMux over WebSocket: accept PADDING before the peer's
 * QX_TRANSPORT_PARAMETERS. A deliberate deviation from 4.2, which counts
 * PADDING as a first frame. */
void qxconn_set_ws(qxconn* c);

#endif
