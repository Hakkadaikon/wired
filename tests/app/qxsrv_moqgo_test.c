#include "app/moqt/qraw/moqrawio.h"
#include "app/moqt/run/moqtrun.h"
#include "app/moqt/ver/moqver.h"
#include "app/qxsrv_fixture.h"
#include "common/bytes/text/text.h"
#include "moqgo_qmux_golden.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* MoQT over QMux pinned to the moq-go interop-client
 * (draft-nandakumar-moq-qmux-moqt-00 over draft-ietf-quic-qmux-02 over
 * RFC 9846 TLS): the client bytes of moqgo_qmux_golden.h go into a qxsrv
 * slot whose tlss is reseeded with the capture's seed, the wired_moqt_
 * hub answers as the interop relay does, and everything the server
 * writes must equal what it wrote to moq-go, byte for byte. The hub
 * wiring below is the capture's server application too
 * (tasks/qmux-peer/seeded includes this file), so both runs make the
 * same calls. */

/* The server clock in the capture and here: no timer fires. */
#define MOQGOQ_T0 1000
/* Server output kept per run: the larger capture with headroom; a
 * longer output fails the comparison. */
#define MOQGOQ_OUT_MAX (8u << 10)

static wired_moqt_hub moqgoq_hub;

/* What the server saw in one run; the hub peer fields are sampled at
 * on_session_close, before the hub clears the slot. ctx is the hub. */
static struct {
  int sessions; /* raw_on_session deliveries */
  int raw;      /* wired_server_session_is_raw at on_session */
  u8  alpn[16];
  usz alpn_n;      /* raw_on_session's negotiated id */
  int streams;     /* wt stream-data deliveries */
  int ver;         /* hub peer draft at close */
  int hub_raw;     /* hub peer raw flag at close */
  int established; /* moqsess_established at close */
  int closes;
  int eof;
  usz out_n;
  u8  out[MOQGOQ_OUT_MAX];
} moqgoq_log;

static void moqgoq_session(void* ctx, wired_wt_session* s, wired_span alpn) {
  moqgoq_log.sessions++;
  moqgoq_log.raw    = wired_server_session_is_raw(s);
  moqgoq_log.alpn_n = (usz)u64_min(alpn.n, sizeof moqgoq_log.alpn);
  bytes_memcpy(moqgoq_log.alpn, alpn.p, moqgoq_log.alpn_n);
  wired_moqt_on_session_raw(ctx, s, alpn);
}

static void moqgoq_data(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  moqgoq_log.streams++;
  wired_moqt_on_stream_data(ctx, s, sid, d, fin);
}

static void moqgoq_closed(void* ctx, wired_wt_session* s) {
  moqgoq_log.closes++;
  moqgoq_log.ver         = (int)moqgoq_hub.peers[0].ver;
  moqgoq_log.hub_raw     = moqgoq_hub.peers[0].raw;
  moqgoq_log.established = moqsess_established(&moqgoq_hub.peers[0].sess);
  wired_moqt_on_session_close(ctx, s);
}

static int moqgoq_untouched(const tlss* t) {
  return t->stage == TLSS_ST_CH && t->rx_len == 0;
}

static int moqgoq_fresh(const qxsrv_conn* c) {
  return c->phase == QXSRV_TLS && moqgoq_untouched(&c->tls);
}

/* Give every slot that has not read a byte yet the capture's tlss seed
 * (ServerHello.random, then the x25519 key); idempotent. */
static void moqgoq_reseed(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (moqgoq_fresh(&q->conns[i])) {
      tlss_init_seeded(&q->conns[i].tls, &q->tls, moqgoq_seed);
    }
  }
}

/* A started TCP side whose application is the wired_moqt_ hub, wired the
 * way examples/moqt_interop does for raw QMux sessions, behind the
 * counting shims above. */
static qxsrv* moqgoq_up(void) {
  qxsrv* q = qxsrvt_start(0);
  bytes_memset(&moqgoq_log, 0, sizeof moqgoq_log);
  if (!q) {
    return 0;
  }
  wired_moqt_init(&moqgoq_hub, wired_moqraw_io());
  qxsrvt_cfg.wt_on_stream_data    = moqgoq_data;
  qxsrvt_cfg.wt_stream_data_ctx   = &moqgoq_hub;
  qxsrvt_cfg.wt_on_stream_reset   = wired_moqt_on_stream_reset;
  qxsrvt_cfg.wt_stream_reset_ctx  = &moqgoq_hub;
  qxsrvt_cfg.wt_on_datagram       = wired_moqt_on_datagram;
  qxsrvt_cfg.wt_datagram_ctx      = &moqgoq_hub;
  qxsrvt_cfg.wt_on_session_close  = moqgoq_closed;
  qxsrvt_cfg.wt_session_close_ctx = &moqgoq_hub;
  g_srvrun_env.raw_on_session     = moqgoq_session;
  g_srvrun_env.raw_session_ctx    = &moqgoq_hub;
  qxsrvt_q                        = q;
  return q;
}

/* One server step at the fixed clock; the hub tick uses the same clock,
 * in the capture and in the replay. */
static void moqgoq_step(qxsrv* q) {
  qxsrv_step(q, &qxsrvt_cfg, MOQGOQ_T0);
  wired_moqt_tick(&moqgoq_hub, MOQGOQ_T0);
}

/* Stop first: the stop's session closes still reach the hub. */
static void moqgoq_end(void) {
  qxsrvt_stop();
  g_srvrun_env.raw_on_session  = 0;
  g_srvrun_env.raw_session_ctx = 0;
  qxsrvt_cfg                   = (srvrun_cfg){0};
}

/* ---- Replay: the client bytes in, the server bytes out. ---- */

static i64 moqgoq_fd;

static int moqgoq_accepted(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_TLS) == 1;
}

/* Send what is left of c2s. */
static void moqgoq_push(wired_span c2s, usz* sent) {
  i64 n;
  if (*sent == c2s.n) {
    return;
  }
  n = tcpc_send(moqgoq_fd, wired_span_of(c2s.p + *sent, c2s.n - *sent));
  *sent += (usz)(n > 0 ? n : 0);
}

/* Half-close once everything was sent and the expected server bytes are
 * in (the capture's client read the server's close before its socket
 * went); returns the new state. */
static int moqgoq_shut(int shut, usz sent, wired_span c2s, usz want) {
  if (shut || sent < c2s.n || moqgoq_log.out_n < want) {
    return shut;
  }
  tcpl_shutdown_wr(moqgoq_fd);
  return 1;
}

static void moqgoq_pull(void) {
  i64 n = tcpc_recv(
      moqgoq_fd, wired_mspan_of(
                     moqgoq_log.out + moqgoq_log.out_n,
                     MOQGOQ_OUT_MAX - moqgoq_log.out_n));
  moqgoq_log.out_n += (usz)(n > 0 ? n : 0);
  moqgoq_log.eof = n == 0;
}

/* Server steps until it closed the connection (EOF) or QXSRVT_WAIT_MS. */
static void moqgoq_pump(qxsrv* q, wired_span c2s, usz want) {
  u64 end  = clock_mono_ms() + QXSRVT_WAIT_MS;
  usz sent = 0;
  int shut = 0;
  while (!moqgoq_log.eof && clock_mono_ms() < end) {
    moqgoq_step(q);
    moqgoq_push(c2s, &sent);
    moqgoq_pull();
    shut = moqgoq_shut(shut, sent, c2s, want);
  }
}

static int moqgoq_drive(qxsrv* q, wired_span c2s, usz want) {
  moqgoq_fd = qxsrvt_connect();
  if (!qxsrvt_until(q, MOQGOQ_T0, 0, moqgoq_accepted)) {
    return 0;
  }
  moqgoq_reseed(q);
  moqgoq_pump(q, c2s, want);
  return moqgoq_log.eof;
}

/* Replay one captured connection; 1 when the server ended it and wrote
 * exactly s2c. */
static int moqgoq_replay(const u8* c2s, usz c2s_n, const u8* s2c, usz s2c_n) {
  qxsrv* q  = moqgoq_up();
  int    ok = q && moqgoq_drive(q, wired_span_of(c2s, c2s_n), s2c_n);
  if (moqgoq_fd > 0) {
    tcpc_close(moqgoq_fd);
  }
  moqgoq_fd = -1;
  moqgoq_end();
  return ok && bytes_span_eq(
                   wired_span_of(moqgoq_log.out, moqgoq_log.out_n),
                   wired_span_of(s2c, s2c_n));
}

static int moqgoq_run_setup(void) {
  return moqgoq_replay(
      moqgoq_setup_c2s, sizeof moqgoq_setup_c2s, moqgoq_setup_s2c,
      sizeof moqgoq_setup_s2c);
}

static int moqgoq_run_sub(void) {
  return moqgoq_replay(
      moqgoq_sub_c2s, sizeof moqgoq_sub_c2s, moqgoq_sub_s2c,
      sizeof moqgoq_sub_s2c);
}

/* moqt draft-22 6.3/9.1 over draft-nandakumar-moq-qmux-moqt-00 8.1: the
 * interop-client's setup-only run. ALPN moqt-22qx negotiated (the hub
 * sees the native id), the SETUP exchange establishes the session, and
 * moq-go's clean close (0x1d, SessionNoError) ends it. */
static void test_moqgo_qmux_setup_replay(void) {
  CHECK(moqgoq_run_setup());
  CHECK(moqgoq_log.sessions == 1);
  CHECK(moqgoq_log.raw == 1);
  CHECK(wired_span_eq_cstr(
      wired_span_of(moqgoq_log.alpn, moqgoq_log.alpn_n), "moqt-22"));
  CHECK(moqgoq_log.established == 1);
  CHECK(moqgoq_log.ver == MOQVER_D22);
  CHECK(moqgoq_log.hub_raw == 1);
  CHECK(moqgoq_log.streams == MOQGOQ_SETUP_STREAM_EVENTS);
  CHECK(moqgoq_log.closes == 1);
}

/* moqt draft-22 9.20 over QMux: the interop-client's subscribe-error
 * run. After SETUP it SUBSCRIBEs a track nobody publishes; the hub's
 * REQUEST_ERROR and the rest of the server flight are in the compared
 * bytes (the capture's TAP line was "ok 1 - subscribe-error"). */
static void test_moqgo_qmux_subscribe_replay(void) {
  CHECK(moqgoq_run_sub());
  CHECK(moqgoq_log.sessions == 1);
  CHECK(moqgoq_log.established == 1);
  CHECK(moqgoq_log.ver == MOQVER_D22);
  CHECK(moqgoq_log.streams == MOQGOQ_SUB_STREAM_EVENTS);
  CHECK(moqgoq_log.closes == 1);
}

void test_qxsrv_moqgo(void) {
  test_moqgo_qmux_setup_replay();
  test_moqgo_qmux_subscribe_replay();
}
