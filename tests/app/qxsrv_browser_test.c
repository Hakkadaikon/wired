#include "app/moqt/qraw/moqrawio.h"
#include "app/moqt/run/moqtrun.h"
#include "app/moqt/ver/moqver.h"
#include "app/qxsrv_fixture.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "moqqmux_browser_golden.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* MoQT over QMux over WebSocket pinned to headless Chrome running
 * @moq/qmux (draft-nandakumar-moq-qmux-moqt-00 over
 * draft-lcurley-qmux-websocket-01 over RFC 6455 over RFC 9846 TLS): the
 * browser bytes of moqqmux_browser_golden.h go into a qxsrv slot whose
 * tlss is reseeded with the capture's seed, the wired_moqt_ hub answers
 * as the interop relay does, and everything the server writes must equal
 * what it wrote to Chrome, byte for byte. The hub wiring below is the
 * capture's server application too (tasks/qmux-peer/seeded includes this
 * file), so both runs make the same calls. */

/* The server clock in the capture and here: no timer fires. */
#define QXBROWSER_T0 1000
/* Server output kept per run: the capture with headroom; a longer
 * output fails the comparison. */
#define QXBROWSER_OUT_MAX (8u << 10)

static wired_moqt_hub qxbrowser_hub;

/* What the server saw in one run; the hub peer fields are sampled at
 * on_session_close, before the hub clears the slot. ctx is the hub. */
static struct {
  int sessions; /* wt_on_session deliveries */
  u8  path[16];
  usz path_n; /* the GET request-target */
  u8  proto[16];
  usz proto_n;     /* the native ALPN the subprotocol picked */
  int streams;     /* wt stream-data deliveries */
  int ver;         /* hub peer draft at close */
  int hub_raw;     /* hub peer raw flag at close */
  int established; /* moqsess_established at close */
  int closes;
  int eof;
  usz out_n;
  u8  out[QXBROWSER_OUT_MAX];
} qxbrowser_log;

static void qxbrowser_session(
    void* ctx, wired_wt_session* s, wired_span path, wired_span protocol) {
  qxbrowser_log.sessions++;
  qxbrowser_log.path_n = (usz)u64_min(path.n, sizeof qxbrowser_log.path);
  bytes_memcpy(qxbrowser_log.path, path.p, qxbrowser_log.path_n);
  qxbrowser_log.proto_n = (usz)u64_min(protocol.n, sizeof qxbrowser_log.proto);
  bytes_memcpy(qxbrowser_log.proto, protocol.p, qxbrowser_log.proto_n);
  wired_moqt_on_session(ctx, s, path, protocol);
}

static void qxbrowser_data(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  qxbrowser_log.streams++;
  wired_moqt_on_stream_data(ctx, s, sid, d, fin);
}

static void qxbrowser_closed(void* ctx, wired_wt_session* s) {
  qxbrowser_log.closes++;
  qxbrowser_log.ver         = (int)qxbrowser_hub.peers[0].ver;
  qxbrowser_log.hub_raw     = qxbrowser_hub.peers[0].raw;
  qxbrowser_log.established = moqsess_established(&qxbrowser_hub.peers[0].sess);
  wired_moqt_on_session_close(ctx, s);
}

static int qxbrowser_untouched(const tlss* t) {
  return t->stage == TLSS_ST_CH && t->rx_len == 0;
}

static int qxbrowser_fresh(const qxsrv_conn* c) {
  return c->phase == QXSRV_TLS && qxbrowser_untouched(&c->tls);
}

/* Give every slot that has not read a byte yet the capture's tlss seed
 * (ServerHello.random, then the x25519 key); idempotent. */
static void qxbrowser_reseed(qxsrv* q) {
  for (usz i = 0; i < QXSRV_MAX_CONNS; i++) {
    if (qxbrowser_fresh(&q->conns[i])) {
      tlss_init_seeded(&q->conns[i].tls, &q->tls, qxbrowser_seed);
    }
  }
}

/* A started TCP side serving WebSocket on /moq whose application is the
 * wired_moqt_ hub, wired the way examples/moqt_interop does for
 * QMux-over-WebSocket sessions, behind the counting shims above. */
static qxsrv* qxbrowser_up(void) {
  qxsrv* q;
  qxsrvt_ws_path = "/moq";
  q              = qxsrvt_start(0);
  qxsrvt_ws_path = 0;
  bytes_memset(&qxbrowser_log, 0, sizeof qxbrowser_log);
  if (!q) {
    return 0;
  }
  wired_moqt_init(&qxbrowser_hub, wired_moqraw_io());
  qxsrvt_cfg.wt_on_session        = qxbrowser_session;
  qxsrvt_cfg.wt_session_ctx       = &qxbrowser_hub;
  qxsrvt_cfg.wt_on_stream_data    = qxbrowser_data;
  qxsrvt_cfg.wt_stream_data_ctx   = &qxbrowser_hub;
  qxsrvt_cfg.wt_on_stream_reset   = wired_moqt_on_stream_reset;
  qxsrvt_cfg.wt_stream_reset_ctx  = &qxbrowser_hub;
  qxsrvt_cfg.wt_on_datagram       = wired_moqt_on_datagram;
  qxsrvt_cfg.wt_datagram_ctx      = &qxbrowser_hub;
  qxsrvt_cfg.wt_on_session_close  = qxbrowser_closed;
  qxsrvt_cfg.wt_session_close_ctx = &qxbrowser_hub;
  qxsrvt_q                        = q;
  return q;
}

/* One server step at the fixed clock; the hub tick uses the same clock,
 * in the capture and in the replay. */
static void qxbrowser_step(qxsrv* q) {
  qxsrv_step(q, &qxsrvt_cfg, QXBROWSER_T0);
  wired_moqt_tick(&qxbrowser_hub, QXBROWSER_T0);
}

static void qxbrowser_end(void) {
  qxsrvt_stop();
  qxsrvt_cfg = (srvrun_cfg){0};
}

/* ---- Replay: the browser bytes in, the server bytes out. ---- */

static i64 qxbrowser_fd;

static int qxbrowser_accepted(void) {
  return qxsrvt_count(qxsrvt_q, QXSRV_TLS) == 1;
}

/* Send what is left of c2s. */
static void qxbrowser_push(wired_span c2s, usz* sent) {
  i64 n;
  if (*sent == c2s.n) {
    return;
  }
  n = tcpc_send(qxbrowser_fd, wired_span_of(c2s.p + *sent, c2s.n - *sent));
  *sent += (usz)(n > 0 ? n : 0);
}

/* Half-close once everything was sent and the expected server bytes are
 * in (the capture's browser read the server's close before its socket
 * went); returns the new state. */
static int qxbrowser_shut(int shut, usz sent, wired_span c2s, usz want) {
  if (shut || sent < c2s.n || qxbrowser_log.out_n < want) {
    return shut;
  }
  tcpl_shutdown_wr(qxbrowser_fd);
  return 1;
}

static void qxbrowser_pull(void) {
  i64 n = tcpc_recv(
      qxbrowser_fd, wired_mspan_of(
                        qxbrowser_log.out + qxbrowser_log.out_n,
                        QXBROWSER_OUT_MAX - qxbrowser_log.out_n));
  qxbrowser_log.out_n += (usz)(n > 0 ? n : 0);
  qxbrowser_log.eof = n == 0;
}

/* Server steps until it closed the connection (EOF) or QXSRVT_WAIT_MS. */
static void qxbrowser_pump(qxsrv* q, wired_span c2s, usz want) {
  u64 end  = clock_mono_ms() + QXSRVT_WAIT_MS;
  usz sent = 0;
  int shut = 0;
  while (!qxbrowser_log.eof && clock_mono_ms() < end) {
    qxbrowser_step(q);
    qxbrowser_push(c2s, &sent);
    qxbrowser_pull();
    shut = qxbrowser_shut(shut, sent, c2s, want);
  }
}

static int qxbrowser_drive(qxsrv* q, wired_span c2s, usz want) {
  qxbrowser_fd = qxsrvt_connect();
  if (!qxsrvt_until(q, QXBROWSER_T0, 0, qxbrowser_accepted)) {
    return 0;
  }
  qxbrowser_reseed(q);
  qxbrowser_pump(q, c2s, want);
  return qxbrowser_log.eof;
}

/* Replay the captured connection; 1 when the server ended it and wrote
 * exactly s2c. */
static int qxbrowser_replay(void) {
  qxsrv* q  = qxbrowser_up();
  int    ok = q && qxbrowser_drive(
                       q, wired_span_of(qxbrowser_c2s, sizeof qxbrowser_c2s),
                       sizeof qxbrowser_s2c);
  if (qxbrowser_fd > 0) {
    tcpc_close(qxbrowser_fd);
  }
  qxbrowser_fd = -1;
  qxbrowser_end();
  return ok && bytes_span_eq(
                   wired_span_of(qxbrowser_log.out, qxbrowser_log.out_n),
                   wired_span_of(qxbrowser_s2c, sizeof qxbrowser_s2c));
}

/* The offset of needle in hay, or -1. */
static i64 qxbrowser_find(wired_span hay, wired_span needle) {
  for (usz i = 0; i + needle.n <= hay.n; i++) {
    if (bytes_span_eq(wired_span_of(hay.p + i, needle.n), needle)) {
      return (i64)i;
    }
  }
  return -1;
}

/* The first TLS record's payload (type-checked), or an empty span. */
static wired_span qxbrowser_rec0(const u8* p, usz n, u8 type) {
  usz len;
  if (n < TLSREC_HDR || p[0] != type) {
    return wired_span_of(0, 0);
  }
  len = be_get_be16(p + 3);
  if (TLSREC_HDR + len > n) {
    return wired_span_of(0, 0);
  }
  return wired_span_of(p + TLSREC_HDR, len);
}

/* legacy_session_id of a ClientHello/ServerHello payload (RFC 8446 4.1.2
 * and 4.1.3: handshake header 4, version 2, random 32, then the length),
 * or an empty span. */
static wired_span qxbrowser_sid(wired_span hs) {
  if (hs.n < 39 || hs.p[38] != 32 || hs.n < 39 + 32) {
    return wired_span_of(0, 0);
  }
  return wired_span_of(hs.p + 39, 32);
}

/* The sid-dependent checks; ch and sh are non-empty handshake payloads
 * (qxbrowser_sid guarantees 39 + 32 bytes once it returns 32). */
static void qxbrowser_check_tls_shape_in(wired_span ch, wired_span sh) {
  /* HRR's sentinel ServerHello.random head (RFC 8446 4.1.3). */
  static const u8 hrr[8] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11};
  /* key_share answer: extension 0x33, length 36, x25519 (0x1d), 32-byte
   * key (RFC 8446 4.2.8). */
  static const u8 ks[8] = {0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20};
  /* X25519MLKEM768's group id 0x11ec in the ClientHello's share list. */
  static const u8 mlkem[2] = {0x11, 0xec};
  static const u8 ccs[6]   = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
  wired_span      ch_sid   = qxbrowser_sid(ch);
  wired_span      sh_sid   = qxbrowser_sid(sh);
  usz             after    = TLSREC_HDR + sh.n;
  CHECK(ch_sid.n == 32 && sh_sid.n == 32);
  if (ch_sid.n != 32 || sh_sid.n != 32) {
    return;
  }
  CHECK(bytes_span_eq(ch_sid, sh_sid));
  CHECK(qxbrowser_find(ch, wired_span_of(mlkem, sizeof mlkem)) >= 0);
  CHECK(!bytes_span_eq(
      wired_span_of(sh.p + 6, 8), wired_span_of(hrr, sizeof hrr)));
  CHECK(qxbrowser_find(sh, wired_span_of(ks, sizeof ks)) >= 0);
  CHECK(after + sizeof ccs <= sizeof qxbrowser_s2c);
  if (after + sizeof ccs <= sizeof qxbrowser_s2c) {
    CHECK(bytes_span_eq(
        wired_span_of(qxbrowser_s2c + after, sizeof ccs),
        wired_span_of(ccs, sizeof ccs)));
  }
}

/* RFC 9846 + RFC 8446 4.1.3/4.1.4 against a real Chrome ClientHello
 * (GREASE, an X25519MLKEM768 share before X25519, a 32-byte session id):
 * x25519 is selected with no HelloRetryRequest, the session id is
 * echoed, and one dummy ChangeCipherSpec follows the ServerHello. All of
 * it inside the byte-compared flight; this spells the shape out. */
static void qxbrowser_check_tls_shape(void) {
  wired_span ch = qxbrowser_rec0(qxbrowser_c2s, sizeof qxbrowser_c2s, 0x16);
  wired_span sh = qxbrowser_rec0(qxbrowser_s2c, sizeof qxbrowser_s2c, 0x16);
  CHECK(ch.n > 0 && sh.n > 0);
  if (ch.n > 0 && sh.n > 0) {
    qxbrowser_check_tls_shape_in(ch, sh);
  }
}

/* draft-lcurley-qmux-websocket-01 3.1/4 + moqt draft-22 6.3/9.1: Chrome
 * with @moq/qmux upgrades on /moq with subprotocol qmux-02.moqt-22,
 * exchanges QX_TRANSPORT_PARAMETERS, reads the hub's control stream,
 * sends its SETUP (established), then closes with CONNECTION_CLOSE
 * (0x1d); the hub's whole flight is byte-equal. */
static void test_moqqmux_browser_ws_replay(void) {
  CHECK(qxbrowser_replay());
  CHECK(qxbrowser_log.sessions == 1);
  CHECK(wired_span_eq_cstr(
      wired_span_of(qxbrowser_log.path, qxbrowser_log.path_n), "/moq"));
  CHECK(wired_span_eq_cstr(
      wired_span_of(qxbrowser_log.proto, qxbrowser_log.proto_n), "moqt-22"));
  CHECK(qxbrowser_log.established == 1);
  CHECK(qxbrowser_log.ver == MOQVER_D22);
  CHECK(qxbrowser_log.hub_raw == 0);
  CHECK(qxbrowser_log.streams == QXBROWSER_STREAM_EVENTS);
  CHECK(qxbrowser_log.closes == 1);
  qxbrowser_check_tls_shape();
}

void test_qxsrv_browser(void) { test_moqqmux_browser_ws_replay(); }
