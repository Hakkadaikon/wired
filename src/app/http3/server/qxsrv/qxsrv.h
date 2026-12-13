#ifndef APP_HTTP3_SERVER_QXSRV_QXSRV_H
#define APP_HTTP3_SERVER_QXSRV_QXSRV_H

/* The TCP side of a srvrun run (draft-ietf-quic-qmux-02): one process-wide
 * listener beside the UDP sockets, its connection slots, the pending bound
 * and the per-slot timers. srvrun polls its fds in the same wait and calls
 * qxsrv_step every step. */

#include "app/http3/server/srvrun/srvrun_impl_cfg.h"

/* Connection slots: one per moqt_chat peer, well above its room sizes. */
#define QXSRV_MAX_CONNS 64
/* Default bound on connections still in their handshake (opt 0). */
#define QXSRV_PENDING_DEFAULT 32
/* TLS handshake deadline after accept (opt 0). */
#define QXSRV_HS_TIMEOUT_MS 10000
/* Deadline for the peer's first QX_TRANSPORT_PARAMETERS (opt 0). */
#define QXSRV_TP_TIMEOUT_MS 10000
/* Shutdown drain wait before the hard close. */
#define QXSRV_DRAIN_MS 3000

typedef enum {
  QXSRV_FREE = 0,
  QXSRV_TLS,
  QXSRV_QMUX,
  QXSRV_WS_HEAD,
  QXSRV_WS,
  QXSRV_H3,
  QXSRV_DRAIN
} qxsrv_phase;

/** One accepted TCP connection. */
typedef struct qxsrv_conn {
  i64         fd;
  qxsrv_phase phase;
  u64         accepted_ms;
  /** The phase's deadline: the slot is closed once the clock reaches it. */
  u64 deadline_ms;
  /** 1 while counted in qxsrv.pending (handshake not finished). */
  int pending;
} qxsrv_conn;

/** The TCP side: listener, slots and the bounds taken from the opt. */
typedef struct qxsrv {
  i64        lfd; /**< listener fd, -1 when stopped */
  qxsrv_conn conns[QXSRV_MAX_CONNS];
  u32        pending;
  u32        pending_max;
  u32        hs_timeout_ms;
  u32        tp_timeout_ms;
} qxsrv;

/* The running TCP side, or 0 when none is. */
qxsrv* qxsrv_active(void);

/* Bind opt->qmux_port (on opt->bind_ipv4) and arm the bounds; 0 when a
 * TCP side already runs or the bind fails. */
qxsrv* qxsrv_start(const srvrun_cfg* cfg, const wired_srvrun_opt* opt);

/* Close the listener and every slot; qxsrv_active() is 0 afterwards. */
void qxsrv_stop(qxsrv* q);

/* Close every slot (the listener stays). */
void qxsrv_close_all(qxsrv* q);

/* Put q's fds and poll(2) events into fds/events (at most cap); returns
 * the count. */
usz qxsrv_poll_set(const qxsrv* q, i64* fds, u16* events, usz cap);

/* One poll(2) over the UDP fds udp[0..n) and q's fds; timeout_ms is cut
 * to q's next deadline. Returns poll's result. */
i64 qxsrv_poll_wait(
    const qxsrv* q, const i64* udp, usz n, u64 timeout_ms, u64 now_ms);

/* Accept what is waiting and run the timers at now_ms. */
void qxsrv_step(qxsrv* q, const srvrun_cfg* cfg, u64 now_ms);

/* The earliest slot deadline, 0 when none. */
u64 qxsrv_next_deadline_ms(const qxsrv* q);

#endif
