#ifndef TESTS_APP_QXSRV_FIXTURE_H
#define TESTS_APP_QXSRV_FIXTURE_H

/* The one shared qxsrv fixture: g_srvrun_env with a TCP side on
 * QXSRVT_PORT, plus loopback client helpers. Every test starts from a
 * stopped qxsrv (qxsrvt_start stops the previous one first). */

#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "app/http3/server/srvrun/srvrun_impl.h"
#include "common/platform/clock/mono.h"
#include "common/platform/thread/thread.h"
#include "realchain_golden.h"
#include "test.h"
#include "tls/tlss_fixture.h"
#include "transport/io/socket/poll/wait.h"
#include "transport/io/socket/tcp/tcpc.h"

#define QXSRVT_PORT 4531
#define QXSRVT_UDP_PORT 4532

static const u8         qxsrvt_lo4[4] = {127, 0, 0, 1};
static wired_srvrun_opt qxsrvt_opt;
static srvrun_cfg       qxsrvt_cfg;
static u8               qxsrvt_scid[6] = {1, 2, 3, 4, 5, 6};
/* A minimal identity: enough for srvrun_serve to route or drop a stray
 * datagram (the guard's poke) without a handshake. */
static wired_srvboot_id qxsrvt_id = {.scid = qxsrvt_scid, .scid_len = 6};
/* The realchain leaf and intermediate; the client trusts the root. */
static wired_span qxsrvt_chain[2];
/* qmux_ws_path of the next qxsrvt_start (WebSocket tests set it). */
static const char* qxsrvt_ws_path;
/* qmux_h3 of the next qxsrvt_start (h3qx tests set it). */
static int qxsrvt_h3;

static void qxsrvt_stop(void) {
  qxsrv* q = qxsrv_active();
  if (q) {
    qxsrv_stop(q);
  }
  g_srvrun_env.qx = 0;
}

/* Stop any running TCP side, then start one with pending_max and the
 * handshake timeout hs_ms (0 = default); 0 when the bind failed. */
static qxsrv* qxsrvt_start_hs(u16 pending_max, u32 hs_ms) {
  qxsrvt_stop();
  qxsrvt_opt = (wired_srvrun_opt){
      .incoming_cpu       = -1,
      .core_id            = -1,
      .qmux_port          = QXSRVT_PORT,
      .qmux_pending_max   = pending_max,
      .qmux_hs_timeout_ms = hs_ms,
      .qmux_alpns         = "moqt-22qx",
      .qmux_ws_path       = qxsrvt_ws_path,
      .qmux_h3            = qxsrvt_h3};
  qxsrvt_cfg = (srvrun_cfg){
      .fd = -1, .id = &qxsrvt_id, .env = &g_srvrun_env, .core_id = -1};
  qxsrvt_chain[0] =
      wired_span_of(realchain_leaf_der, sizeof realchain_leaf_der);
  qxsrvt_chain[1] = wired_span_of(realchain_int_der, sizeof realchain_int_der);
  qxsrvt_id.cert_seed   = realchain_leaf_priv;
  qxsrvt_id.chain       = qxsrvt_chain;
  qxsrvt_id.chain_count = 2;
  g_srvrun_env.qx       = qxsrv_start(&qxsrvt_cfg, &qxsrvt_opt);
  return g_srvrun_env.qx;
}

static qxsrv* qxsrvt_start(u16 pending_max) {
  return qxsrvt_start_hs(pending_max, 0);
}

/* Hang guard: unless cancelled within QXSRVT_DOG_MS, request shutdown and
 * poke the UDP port, so a step or run that would block forever returns
 * and the test fails a CHECK instead of wedging the suite. */
#define QXSRVT_DOG_MS 2000

static int          qxsrvt_dog_done;
static wired_thread qxsrvt_dog_t;

static int qxsrvt_dog_cancelled(void) {
  return __atomic_load_n(&qxsrvt_dog_done, __ATOMIC_ACQUIRE);
}

static void qxsrvt_dog_run(void* arg) {
  u64      until = clock_mono_ms() + QXSRVT_DOG_MS;
  sockaddr to;
  i64      fd;
  (void)arg;
  while (!qxsrvt_dog_cancelled() && clock_mono_ms() < until) {
    wired_arch_poll(0, 0, 5);
  }
  if (qxsrvt_dog_cancelled()) {
    return;
  }
  __atomic_store_n(wired_srvrun_shutdown_word(), 1, __ATOMIC_RELEASE);
  fd = wired_udp_socket();
  wired_udp_addr(&to, QXSRVT_UDP_PORT, qxsrvt_lo4);
  wired_udp_send(fd, &to, wired_span_of(qxsrvt_lo4, 1));
  wired_udp_close(fd);
}

static int qxsrvt_dog_start(void) {
  qxsrvt_dog_done = 0;
  return wired_thread_start(&qxsrvt_dog_t, qxsrvt_dog_run, 0) == 0;
}

/* Cancel the guard; 1 when it never fired (the shutdown word is reset
 * either way). */
static int qxsrvt_dog_stop(void) {
  int fired;
  __atomic_store_n(&qxsrvt_dog_done, 1, __ATOMIC_RELEASE);
  wired_thread_join(&qxsrvt_dog_t);
  fired = __atomic_load_n(wired_srvrun_shutdown_word(), __ATOMIC_ACQUIRE);
  __atomic_store_n(wired_srvrun_shutdown_word(), 0, __ATOMIC_RELEASE);
  return !fired;
}

/* A loopback client connected to QXSRVT_PORT, or -1. */
static i64 qxsrvt_connect(void) {
  sockaddr sa;
  i64      fd;
  int      r = 0;
  wired_udp_addr(&sa, QXSRVT_PORT, qxsrvt_lo4);
  fd = tcpc_open(&sa, WIRED_AF_INET);
  for (int i = 0; i < 100 && r == 0; i++) {
    r = tcpc_ready(fd);
    wired_arch_poll(0, 0, 5);
  }
  return r == 1 ? fd : -1;
}

/* 1 when fd reads EOF within a second. */
static int qxsrvt_eof(i64 fd) {
  u8 b[1];
  poll_wait_readable(fd, 1000);
  return tcpc_recv(fd, wired_mspan_of(b, sizeof b)) == 0;
}

static int qxsrvt_count(const qxsrv* q, qxsrv_phase ph) {
  int n = 0;
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    n += q->conns[i].phase == ph;
  }
  return n;
}

/* A UDP socket bound on 127.0.0.1:port, or -1. */
static i64 qxsrvt_udp(u16 port) {
  sockaddr sa;
  i64      fd = wired_udp_socket();
  wired_udp_addr(&sa, port, qxsrvt_lo4);
  if (wired_udp_bind(fd, &sa) < 0) {
    wired_udp_close(fd);
    return -1;
  }
  return fd;
}

/* srvrun state over g_srvrun_env's own (cleared) slots. */
static srvrun_state qxsrvt_state(void) {
  bytes_memset(g_srvrun_env.conns, 0, sizeof g_srvrun_env.conns);
  g_srvrun_env.dgring_n = 0; /* else the wait is forced bounded */
  conntable_init(g_srvrun_env.table, WIRED_CONNTABLE_CAP);
  return (srvrun_state){g_srvrun_env.table, g_srvrun_env.conns};
}

/* ---- The QMux client: tlsc + a client qxconn over loopback TCP. ---- */

/* The most stream bytes a test receives: the held-view payload, equal to
 * CHATLIVE_FRAG_MAX (examples/moqt_chat/server/live/chatlive.c), the
 * largest fragment the chat example hands qxsrv_send. That macro sits in
 * an example's .c, which tests cannot include: keep the two equal. */
#define QXSRVT_GOT_MAX (1u << 20)
/* Client plaintext staged per call: a 140 000-byte send plus headers. */
#define QXSRVT_PT_MAX (160u << 10)
/* Wall-clock bound on every loopback wait. */
#define QXSRVT_WAIT_MS 5000
/* The client's validity clock (realchain certificates). */
#define QXSRVT_NOW 20270101000000ull

typedef struct {
  i64        fd;
  tlsc       tls;
  qxconn     qx;
  qxrec_rx   rec;
  wired_obuf ob; /* ciphertext not yet sent, from out_off on */
  usz        out_off;
  u64        now;
  int        no_tp;   /* never send our QX_TRANSPORT_PARAMETERS */
  int        started; /* qxconn_start done */
  int        eof;
  int        seq;          /* event order */
  int        closed_at;    /* qxconn on_close */
  int        tlsclosed_at; /* TLSC_CLOSED */
  int        eof_at;
  int        ready;
  int        cause;
  u64        code;
  int        fins;
  int        dgrams;   /* DATAGRAMs received */
  int        resets;   /* RESET_STREAMs received */
  u64        last_sid; /* stream of the last data received */
  /* WebSocket tests: decrypted bytes and QMux output go here instead of
   * qxrec and the TLS seal (0 = plain QMux). */
  void (*app_hook)(wired_span app);
  void (*pt_hook)(wired_span pt);
  usz got_n;
  u8  app[TLSC_RX_CAP];
  u8  pt[QXSRVT_PT_MAX];
  u8  out[QXSRV_TX_BUF];
  u8  got[QXSRVT_GOT_MAX];
} qxsrvt_client;

static qxsrvt_client qxsrvt_cl;

/* Per-test tap on every client on_stream delivery (0 = none). */
static void (*qxsrvt_cl_stream_hook)(u64 sid, wired_span d, int fin);

/* Per-test tap on every client on_datagram delivery (0 = none). */
static void (*qxsrvt_cl_dgram_hook)(wired_span d);

static void qxsrvt_cl_stream(void* ctx, u64 sid, wired_span d, int fin) {
  (void)ctx;
  if (qxsrvt_cl_stream_hook) {
    qxsrvt_cl_stream_hook(sid, d, fin);
  }
  qxsrvt_cl.last_sid = sid;
  if (qxsrvt_cl.got_n + d.n <= QXSRVT_GOT_MAX) {
    bytes_memcpy(qxsrvt_cl.got + qxsrvt_cl.got_n, d.p, d.n);
    qxsrvt_cl.got_n += d.n;
  }
  qxsrvt_cl.fins += fin != 0;
}

static void qxsrvt_cl_code(void* ctx, u64 sid, u64 code) {
  (void)ctx, (void)sid, (void)code;
}

/* Per-test tap on every client on_reset, called while the stream's slot
 * still holds the reset (0 = none). */
static void (*qxsrvt_cl_reset_hook)(u64 sid, u64 code);

static void qxsrvt_cl_reset(void* ctx, u64 sid, u64 code) {
  (void)ctx;
  if (qxsrvt_cl_reset_hook) {
    qxsrvt_cl_reset_hook(sid, code);
  }
  qxsrvt_cl.resets++;
}

static void qxsrvt_cl_dgram(void* ctx, wired_span d) {
  (void)ctx;
  if (qxsrvt_cl_dgram_hook) {
    qxsrvt_cl_dgram_hook(d);
  }
  qxsrvt_cl.dgrams++;
}

static void qxsrvt_cl_ready(void* ctx) {
  (void)ctx;
  qxsrvt_cl.ready = 1;
}

static void qxsrvt_cl_closed(void* ctx, int cause, u64 code, wired_span r) {
  (void)ctx, (void)r;
  qxsrvt_cl.closed_at = ++qxsrvt_cl.seq;
  qxsrvt_cl.cause     = cause;
  qxsrvt_cl.code      = code;
}

static const qxconn_ev qxsrvt_cl_ev = {
    qxsrvt_cl_stream, qxsrvt_cl_reset, qxsrvt_cl_code,
    qxsrvt_cl_dgram,  qxsrvt_cl_ready, qxsrvt_cl_closed,
};

/* Seal QMux bytes into client TLS records. */
static void qxsrvt_cl_seal(wired_span pt) {
  for (usz off = 0; off < pt.n;) {
    usz k = (usz)u64_min(pt.n - off, TLSREC_PLAIN_MAX);
    tlsc_seal(&qxsrvt_cl.tls, wired_span_of(pt.p + off, k), &qxsrvt_cl.ob);
    off += k;
  }
}

static wired_obuf qxsrvt_cl_pt(void) {
  return obuf_of(qxsrvt_cl.pt, sizeof qxsrvt_cl.pt);
}

static void qxsrvt_cl_flush_pt(const wired_obuf* o) {
  if (qxsrvt_cl.pt_hook) {
    qxsrvt_cl.pt_hook(wired_span_of(o->p, o->len));
    return;
  }
  qxsrvt_cl_seal(wired_span_of(o->p, o->len));
}

static int qxsrvt_cl_rec(void* ctx, wired_span frames) {
  wired_obuf o = qxsrvt_cl_pt();
  (void)ctx;
  qxconn_on_record(&qxsrvt_cl.qx, frames, &o, qxsrvt_cl.now);
  qxsrvt_cl_flush_pt(&o);
  return 1;
}

static void qxsrvt_cl_start(void) {
  wired_obuf o = qxsrvt_cl_pt();
  if (qxsrvt_cl.started || qxsrvt_cl.no_tp ||
      qxsrvt_cl.tls.state != TLSC_OPEN) {
    return;
  }
  qxsrvt_cl.started = qxconn_start(&qxsrvt_cl.qx, &o);
  qxsrvt_cl_flush_pt(&o);
}

static void qxsrvt_cl_take(usz n) {
  wired_obuf app = obuf_of(qxsrvt_cl.app, sizeof qxsrvt_cl.app);
  tlsc_take(&qxsrvt_cl.tls, n, &qxsrvt_cl.ob, &app);
  qxsrvt_cl_start();
  /* the records before a close_notify taken in the same call come first */
  if (qxsrvt_cl.app_hook) {
    qxsrvt_cl.app_hook(wired_span_of(app.p, app.len));
  } else {
    qxrec_feed(&qxsrvt_cl.rec, wired_span_of(app.p, app.len), qxsrvt_cl_rec, 0);
  }
  if (qxsrvt_cl.tls.state == TLSC_CLOSED && !qxsrvt_cl.tlsclosed_at) {
    qxsrvt_cl.tlsclosed_at = ++qxsrvt_cl.seq;
  }
}

static void qxsrvt_cl_eof(void) {
  qxsrvt_cl.eof    = 1;
  qxsrvt_cl.eof_at = ++qxsrvt_cl.seq;
}

/* One receive of at most budget bytes; returns the bytes taken (0 when
 * nothing came). Once TLS is final only EOF is looked for. */
static usz qxsrvt_cl_read_one(usz budget) {
  u8          b[1];
  wired_mspan r = tlsc_room(&qxsrvt_cl.tls);
  i64         n;
  if (r.n == 0) {
    r = wired_mspan_of(b, sizeof b);
  }
  r.n = (usz)u64_min(r.n, budget);
  n   = tcpc_recv(qxsrvt_cl.fd, r);
  if (n == 0) {
    qxsrvt_cl_eof();
  }
  if (n <= 0 || r.p == b) {
    return 0;
  }
  qxsrvt_cl_take((usz)n);
  return (usz)n;
}

static void qxsrvt_cl_send(void) {
  i64 n;
  if (qxsrvt_cl.out_off == qxsrvt_cl.ob.len || qxsrvt_cl.fd < 0) {
    return;
  }
  n = tcpc_send(
      qxsrvt_cl.fd, wired_span_of(
                        qxsrvt_cl.out + qxsrvt_cl.out_off,
                        qxsrvt_cl.ob.len - qxsrvt_cl.out_off));
  if (n > 0) {
    qxsrvt_cl.out_off += (usz)n;
  }
  if (qxsrvt_cl.out_off == qxsrvt_cl.ob.len) {
    qxsrvt_cl.out_off = qxsrvt_cl.ob.len = 0;
  }
}

/* Send what is queued, read up to rd bytes, send the answers. */
static void qxsrvt_cl_io(usz rd) {
  qxsrvt_cl_send();
  while (rd && !qxsrvt_cl.eof && qxsrvt_cl.fd >= 0) {
    usz n = qxsrvt_cl_read_one(rd);
    if (n == 0) {
      break;
    }
    rd -= n;
  }
  qxsrvt_cl_send();
}

typedef int (*qxsrvt_pred)(void);

/* Server steps at now plus client io (rd bytes a round) until pred holds
 * or QXSRVT_WAIT_MS passed; returns pred(). */
static int qxsrvt_until(qxsrv* q, u64 now, usz rd, qxsrvt_pred pred) {
  u64 end = clock_mono_ms() + QXSRVT_WAIT_MS;
  while (!pred() && clock_mono_ms() < end) {
    qxsrv_step(q, &qxsrvt_cfg, now);
    qxsrvt_cl.now = now;
    qxsrvt_cl_io(rd);
  }
  return pred();
}

/* n rounds of server step at now and client io. */
static void qxsrvt_rounds(qxsrv* q, u64 now, usz rd, int n) {
  for (int i = 0; i < n; i++) {
    qxsrv_step(q, &qxsrvt_cfg, now);
    qxsrvt_cl.now = now;
    qxsrvt_cl_io(rd);
  }
}

static const u8 qxsrvt_alpn[] = {9,   'm', 'o', 'q', 't',
                                 '-', '2', '2', 'q', 'x'};

/* The client's ALPN protocol list (length-prefixed ids); .n == 0 offers
 * the default moqt-22qx. h3qx tests override it per test. */
static wired_span qxsrvt_cl_alpn;

static wired_span qxsrvt_cl_alpn_pick(void) {
  return qxsrvt_cl_alpn.n ? qxsrvt_cl_alpn
                          : wired_span_of(qxsrvt_alpn, sizeof qxsrvt_alpn);
}

/* The client's transport parameters for the next qxsrvt_cl_new (0 = the
 * server's own, q->local). */
static const qxtp* qxsrvt_cl_tp;

/* A fresh client connected to QXSRVT_PORT with its ClientHello queued;
 * its qxconn uses q's parameters unless qxsrvt_cl_tp is set. */
static int qxsrvt_cl_new(qxsrv* q, u64 now, int no_tp) {
  bytes_memset(&qxsrvt_cl, 0, sizeof qxsrvt_cl);
  qxsrvt_cl.ob    = obuf_of(qxsrvt_cl.out, sizeof qxsrvt_cl.out);
  qxsrvt_cl.no_tp = no_tp;
  qxsrvt_cl.now   = now;
  qxsrvt_cl.fd    = qxsrvt_connect();
  tlss_fixture_trust(
      wired_span_of(realchain_root_der, sizeof realchain_root_der));
  qxrec_rx_init(&qxsrvt_cl.rec, QXREC_MAX);
  qxconn_init(
      &qxsrvt_cl.qx, 0, qxsrvt_cl_tp ? qxsrvt_cl_tp : &q->local, &qxsrvt_cl_ev,
      0, now, 0);
  return qxsrvt_cl.fd >= 0 &&
         tlsc_start(
             &qxsrvt_cl.tls,
             &(tlsc_cfg){
                 &tlss_fixture_cs, wired_span_of((const u8*)"example.com", 11),
                 QXSRVT_NOW, qxsrvt_cl_alpn_pick()},
             &qxsrvt_cl.ob);
}

static qxsrv* qxsrvt_q; /* the side qxsrvt_open waits on */

static int qxsrvt_both_ready(void) {
  return qxsrvt_cl.ready && qxsrvt_q->pending == 0;
}

static int qxsrvt_cl_is_ready(void) { return qxsrvt_cl.ready; }

/* Connect and run until both QMux ends saw the other's transport
 * parameters (only the server's when no_tp). */
static int qxsrvt_open_tp(qxsrv* q, u64 now, int no_tp) {
  qxsrvt_q = q;
  if (!qxsrvt_cl_new(q, now, no_tp)) {
    return 0;
  }
  return qxsrvt_until(
      q, now, TLSC_RX_CAP, no_tp ? qxsrvt_cl_is_ready : qxsrvt_both_ready);
}

static int qxsrvt_open(qxsrv* q, u64 now) { return qxsrvt_open_tp(q, now, 0); }

/* The first slot past its handshake. */
static qxsrv_conn* qxsrvt_slot(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (q->conns[i].phase == QXSRV_QMUX || q->conns[i].phase == QXSRV_DRAIN) {
      return &q->conns[i];
    }
  }
  return 0;
}

/* Client QMux bytes: a stream send, sealed and queued. */
static int qxsrvt_cl_stream_send(u64 sid, wired_span d, int fin) {
  wired_obuf o  = qxsrvt_cl_pt();
  int        ok = qxconn_send(&qxsrvt_cl.qx, sid, d, fin, &o);
  qxsrvt_cl_flush_pt(&o);
  return ok;
}

/* Close the client and stop the TCP side (every test ends here). */
static void qxsrvt_end(void) {
  if (qxsrvt_cl.fd > 0) { /* 0: never opened (static storage) */
    tcpc_close(qxsrvt_cl.fd);
  }
  qxsrvt_cl.fd = -1;
  qxsrvt_stop();
}

#endif
