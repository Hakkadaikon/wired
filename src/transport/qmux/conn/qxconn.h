#ifndef TRANSPORT_QMUX_CONN_QXCONN_H
#define TRANSPORT_QMUX_CONN_QXCONN_H

/* QMux connection engine (draft-ietf-quic-qmux-02 4.2, 4.3, 7): the
 * lifecycle from the first QX_TRANSPORT_PARAMETERS to the close. Pure:
 * frames of complete records in, whole records out, time passed in. */

#include "common/bytes/span/span.h"
#include "transport/qmux/frame/qxfr.h"
#include "transport/qmux/mon/qxmon.h"
#include "transport/qmux/tp/qxtp.h"
#include "transport/stream/flow/flow/finalsize.h"

/* Scratch for one control record's frames: the QX_TRANSPORT_PARAMETERS
 * frame (8 + 2 + at most 128 parameter bytes) or a CONNECTION_CLOSE
 * (1 + 8 + 8 + 2 header bytes, so a reason up to 237 bytes). */
#define QXCONN_CTRL_MAX 256
/* One record of credit: MAX_DATA, two MAX_STREAMS and about 55
 * MAX_STREAM_DATA (at most 17 bytes each); the rest waits for the next
 * flush. */
#define QXCONN_FC_MAX 1024
/* Out room the credit flush (in qxconn_on_record and qxconn_tick) needs:
 * the frames plus an 8-byte Size. With less room no credit is sent and it
 * waits for a later call, so a driver should offer at least this much. */
#define QXCONN_FC_ROOM (QXCONN_FC_MAX + 8)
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
  QXCONN_CAUSE_ABRUPT,     /* underlying transport lost (7.4) */
  /* underlying transport closed cleanly with no CONNECTION_CLOSE (7.4) */
  QXCONN_CAUSE_TRANSPORT_CLOSE
};

/* Connection states. */
enum {
  QXCONN_ST_WAIT_TP = 0, /* peer QX_TRANSPORT_PARAMETERS not yet seen */
  QXCONN_ST_OPEN,
  QXCONN_ST_CLOSING, /* CONNECTION_CLOSE sent or received: discard input */
  QXCONN_ST_CLOSED
};

/* Stream slots: the peer's 100 bidi + 100 uni streams (the MoQT
 * initial_max_streams_*) plus our own. */
#define QXCONN_MAX_STREAMS 256
/* Cap on each local initial_max_streams_* (qxconn_init clamps to it): the
 * peer's streams then always fit, with 56 slots left for our own. */
#define QXCONN_PEER_STREAMS_MAX 100

/* One stream. rx.highest is the bytes received: data arrives in order
 * (draft-ietf-quic-qmux-02 4.1), so nothing is buffered. */
typedef struct {
  u64       id;
  u64       rx_max;    /* receive credit we advertised */
  u64       tx_off;    /* bytes written */
  u64       tx_max;    /* send credit from the peer */
  u64       tx_blk;    /* 1 + the limit of the last STREAM_DATA_BLOCKED */
  u64       rx_code;   /* the peer's reset error code, once reset */
  u64       rx_rel;    /* smallest Reliable Size the peer sent */
  u64       stop_code; /* the peer's STOP_SENDING code, while stop_due */
  finalsize rx;
  u8        used;
  u8        held;     /* no credit raise while set */
  u8        rx_reset; /* peer reset signalled: later data is dropped */
  u8        rx_wait;  /* peer reset waiting for data up to rx_rel */
  u8        tx_done;  /* FIN or RESET_STREAM written, or receive-only */
  u8        stop_due; /* the RESET_STREAM answering STOP_SENDING is owed */
} qxconn_strm;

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
  u64              rx_data;       /* stream bytes received, final sizes */
  u64              rx_max_data;   /* connection credit we advertised */
  u64              tx_data;       /* stream bytes written */
  u64              tx_max_data;   /* connection credit from the peer */
  u64              tx_dblk;       /* 1 + the limit of the last DATA_BLOCKED */
  u64              peer_next[2];  /* [uni]: peer streams opened so far */
  u64              peer_max[2];   /* [uni]: streams the peer may open */
  u64              peer_freed[2]; /* [uni]: closed, not yet in MAX_STREAMS */
  u64              own_next[2];   /* [uni]: our streams opened so far */
  u64              own_live;      /* our streams holding a slot */
  u64              own_max[2];    /* [uni]: streams we may open */
  qxconn_strm      strm[QXCONN_MAX_STREAMS];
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
 * here (qxrec does not report them): the driver counts qxrec_rx.empty
 * into qxmon_record on c->mon (12.2) itself and closes with qxconn_error
 * when it trips. Returns 1 while open (or
 * waiting for the peer's parameters), 0 once closing or closed; out may
 * then hold one CONNECTION_CLOSE record. Credit raises are written only
 * when out has QXCONN_FC_ROOM bytes free. */
int qxconn_on_record(qxconn* c, wired_span frames, wired_obuf* out, u64 now_ms);

/* A record was completely written: restarts the idle timer (7.1). */
void qxconn_on_written(qxconn* c, u64 now_ms);

/* Fire timers. Idle for longer than the idle timeout closes without
 * writing a frame (7.2, cause IDLE); a missing peer QX_TRANSPORT_PARAMETERS
 * past its timeout closes with PROTOCOL_VIOLATION. While open it also
 * writes the credit due (a released qxconn_hold), given QXCONN_FC_ROOM,
 * and the RESET_STREAM answers to STOP_SENDING that did not fit before.
 * Returns 1 while open, else 0. */
int qxconn_tick(qxconn* c, wired_obuf* out, u64 now_ms);

/* Close with an application CONNECTION_CLOSE (0x1d, RFC 9000 19.19).
 * A reason longer than QXCONN_REASON_MAX is truncated. Returns 1, or 0
 * when not started, already closing or out has no room. */
int qxconn_close(qxconn* c, u64 app_code, wired_span reason, wired_obuf* out);

/* The underlying transport is gone (7.4): close without output; cause is
 * QXCONN_CAUSE_ABRUPT (lost) or QXCONN_CAUSE_TRANSPORT_CLOSE (clean). */
void qxconn_abort(qxconn* c, int cause);

/* Close with the transport error err (0x1c, RFC 9000 19.19) the driver
 * found: a record-layer error (3.2) or an abuse monitor trip (12.2).
 * Nothing happens once closing. */
void qxconn_error(qxconn* c, u64 err, wired_obuf* out);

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

/* Open our next stream (RFC 9000 2.1). Returns its id, or -1 before the
 * peer's QX_TRANSPORT_PARAMETERS, without stream credit (MAX_STREAMS) or
 * with every slot in use. */
i64 qxconn_open(qxconn* c, int bidi);

/* Write data (and FIN when fin) on stream sid, in order, as STREAM frames
 * in records no larger than the peer's max_record_size (4.1, 5.2). No data
 * and no FIN writes nothing and returns 1.
 * All or nothing: returns 1 written, 0 refused (unknown or finished
 * stream, a RESET_STREAM owed to the peer's STOP_SENDING, not open, no
 * credit, out too small). A refusal for credit writes
 * one STREAM_DATA_BLOCKED / DATA_BLOCKED per limit value (RFC 9000 4.1). */
int qxconn_send(qxconn* c, u64 sid, wired_span data, int fin, wired_obuf* out);

/* 1 while sid can still send: known, not finished or reset, no
 * RESET_STREAM owed to STOP_SENDING, and the connection open with our
 * parameters sent. */
int qxconn_writable(qxconn* c, u64 sid);

/* Bytes qxconn_send takes on sid now: the smaller of the stream's and the
 * connection's send credit; 0 when qxconn_writable is 0. */
u64 qxconn_credit(qxconn* c, u64 sid);

/* Bytes received on sid so far; inside on_stream they include the chunk
 * being delivered, so that chunk began at offset 0 when this equals its
 * length. 0 for an unknown stream. */
u64 qxconn_rx_bytes(qxconn* c, u64 sid);

/* Abandon sending on sid with RESET_STREAM (RFC 9000 19.4), or with
 * RESET_STREAM_AT when reliable_size > 0 and the peer advertised
 * reset_stream_at (draft-ietf-quic-reliable-stream-reset-11 4); its
 * Reliable Size is capped at the bytes written. Returns 1, or 0 for an
 * unknown or finished stream or no room. A stream is reset once, so its
 * Reliable Size never grows (5.2). */
int qxconn_reset(
    qxconn* c, u64 sid, u64 code, u64 reliable_size, wired_obuf* out);

/* Ask the peer to stop sending on sid with STOP_SENDING (RFC 9000 19.5).
 * Returns 1, or 0 for an unknown stream, one already finished or reset by
 * the peer, or no room. Each call writes another STOP_SENDING: the caller
 * limits repeats. */
int qxconn_stop(qxconn* c, u64 sid, u64 code, wired_obuf* out);

/* Hold (1) or release (0) sid's receive credit: while held no
 * MAX_STREAM_DATA is sent, so the peer stops at the credit it has (6).
 * A release is sent by the next qxconn_on_record or qxconn_tick. Returns
 * 1, or 0 for an unknown stream. */
int qxconn_hold(qxconn* c, u64 sid, int hold);

/* Write payload as one DATAGRAM frame in its own record (RFC 9221 4).
 * Returns 1, or 0 when not open, the peer's max_datagram_frame_size is 0,
 * payload exceeds qxconn_dgram_max or out has no room. */
int qxconn_send_dgram(qxconn* c, wired_span payload, wired_obuf* out);

/* Largest payload qxconn_send_dgram takes: the peer's
 * max_datagram_frame_size and max_record_size, less the type byte
 * (draft-ietf-quic-qmux-02 9.1); 0 when the peer accepts none. */
usz qxconn_dgram_max(const qxconn* c);

#endif
