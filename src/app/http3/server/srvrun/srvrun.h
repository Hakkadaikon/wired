#ifndef WIRED_SRVRUN_SRVRUN_H
#define WIRED_SRVRUN_SRVRUN_H

#include "app/http1/h1/h1post.h"
#include "app/http3/server/srvboot/srvboot.h"
#include "app/http3/server/srvinbox/srvinbox.h"
#include "app/http3/server/srvloop/srvloop.h"
#include "app/http3/server/srvxdp/srvxdp.h"
#include "app/qpack/qpack/field.h"
#include "app/webtransport/capsule/wtcapsule/wtcapsule.h"
#include "app/webtransport/session/session/session.h"

/** @file
 * The complete server event loop: the sanctioned socket-owning layer over the
 * socket-free srvboot/srvloop core. */

/** Opaque: one server loop instance's mutable state (connection table,
 * response/rx storage, pacing scratch). wired_server_run/wired_server_run_opt
 * drive a single process-wide instance of this internally; wired_srvrun_env_*
 * plus wired_srvrun_serve_env let a caller allocate and run additional,
 * independent instances (e.g. one per thread). Never dereference members
 * directly -- allocate wired_srvrun_env_size() bytes and pass the pointer
 * through. */
typedef struct wired_srvrun_env wired_srvrun_env;

/** draft-ietf-webtrans-http3-15 SS4: app-facing delivery of one received
 * QUIC DATAGRAM (RFC 9221 5) associated with a WebTransport session, drained
 * from wired_srvloop's rx_datagrams queue once per connection step. data is a
 * view into per-step scratch, not valid past the call.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the session the datagram is associated with
 * @param data the datagram's payload bytes */
typedef void (*wired_wt_on_datagram)(
    void* app_ctx, wired_wt_session* s, wired_span data);

/** draft-ietf-webtrans-http3-15 4.3: app-facing delivery of one reassembled
 * chunk of a WebTransport bidi/uni stream's bytes, drained from wired_srvloop's
 * wt_streams/wt_uni_streams once per connection step. data is a view into
 * per-step scratch, not valid past the call. fin=1 marks the stream's end.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the session the stream is associated with
 * @param stream_id the WT bidi/uni stream id
 * @param data the bytes newly in order since the previous call, past the
 *   signal/type byte; the FIN can arrive on a later call with no bytes, so
 *   collect a message until fin=1 before matching it
 * @param fin 1 once the stream's FIN has been seen */
typedef void (*wired_wt_on_stream_data)(
    void*             app_ctx,
    wired_wt_session* s,
    u64               stream_id,
    wired_span        data,
    int               fin);

/** draft-ietf-webtrans-http3-15 4.4 (WTH3-040): app-facing delivery of a
 * RESET_STREAM/STOP_SENDING received on one of session s's own WT bidi/uni
 * streams. "If a RESET_STREAM or STOP_SENDING frame is received with an
 * error code outside the WT_APPLICATION_ERROR range, then the implementation
 * should deliver this to the application as a stream reset with no
 * application error code" -- mapped is 1 when the wire error code fell
 * inside the WT_APPLICATION_ERROR range (wired_wterrmap_from_http3 accepted
 * it) and app_error_code is the recovered WebTransport application error
 * code, or mapped is 0 (app_error_code left at 0, not itself meaningful) for
 * a wire code outside that range or on a reserved codepoint.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the session the stream is associated with
 * @param stream_id the WT bidi/uni stream id the reset arrived on
 * @param mapped 1 if app_error_code is a recovered WT application error code
 * @param app_error_code the recovered code, valid only when mapped is 1 */
typedef void (*wired_wt_on_stream_reset)(
    void*             app_ctx,
    wired_wt_session* s,
    u64               stream_id,
    int               mapped,
    u32               app_error_code);

/** WebTransport subprotocol negotiation (draft-ietf-webtrans-http3-15 SS3.4):
 * app-facing notification that a WebTransport session was established (its
 * 2xx accept response has been built). path and protocol are views into
 * per-connection/per-call scratch, not valid past the call.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the session that was just established
 * @param path the Extended CONNECT's :path value
 * @param protocol the negotiated subprotocol (the raw token, not its
 *   sf-string encoding); empty when no subprotocol was negotiated */
typedef void (*wired_wt_on_session)(
    void* app_ctx, wired_wt_session* s, wired_span path, wired_span protocol);

/** A reference to s, a session the run handed to the app (a callback's
 * argument, or a wired_wt_ref_get result), to keep across steps.
 * @param s an open session
 * @return the reference */
wired_wt_ref wired_wt_ref_of(wired_wt_session* s);

/** Resolve r: its session while it is still open on a live connection of
 * the calling worker's run, else 0 -- after it closed, and also after a
 * new session reused its storage, so a stale reference is refused instead
 * of acting on another peer. Resolve once per step, not per packet.
 * @param r a reference from wired_wt_ref_of, or zeroed (resolves to 0)
 * @return the session, or 0 when r is stale */
wired_wt_session* wired_wt_ref_get(wired_wt_ref r);

/** App-facing notification that a WebTransport session ended server-side:
 * its own CONNECT stream closed, it violated a WT flow-control limit, the
 * server sent WT_CLOSE_SESSION, or its whole connection tore down (peer
 * CONNECTION_CLOSE, boot failure, or the idle-timeout sweep). Fires once
 * per session, before the session object's storage can be reused by a
 * later connection -- an app keying its own per-session state on the
 * wired_wt_session pointer MUST release that state here, or a reconnecting
 * client landing in the reused slot inherits the dead session's identity.
 * s is only valid for the duration of the call.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the session that ended */
typedef void (*wired_wt_on_session_close)(void* app_ctx, wired_wt_session* s);

/** draft-ietf-webtrans-http3-15 4.7: the peer sent WT_DRAIN_SESSION on s's
 * CONNECT stream -- an advisory request to wind the session down soon. The
 * session stays open; the app decides when to close it. Fires once per
 * session, however often the peer repeats the capsule. s is only valid for
 * the duration of the call.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the session the peer asked to drain */
typedef void (*wired_wt_on_session_draining)(
    void* app_ctx, wired_wt_session* s);

/** draft-ietf-webtrans-http3-16 5.3/5.6.2, RFC 9000 4.6: a server-initiated
 * stream open on s (wired_server_wt_open_*) returned -1 for lack of credit
 * -- the peer's WT_MAX_STREAMS / WT_MAX_DATA / QUIC MAX_STREAMS limit, or
 * s's share of the WT send slots -- and the same open would now succeed.
 * Fires once per refusal, from the connection's step; the open may be
 * retried from inside the callback. s is only valid for the call.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the session whose refused open can now proceed */
typedef void (*wired_wt_on_stream_credit)(void* app_ctx, wired_wt_session* s);

/** draft-ietf-moq-transport-19 3.1.5 / -22 6.2.2 (native QUIC): app-facing
 * notification that a raw-QUIC application connection (its ALPN one of
 * wired_srvboot_id.raw_alpns) got its implicit session. The session is
 * created when the handshake is confirmed and is reported before any of
 * its stream bytes are delivered; it then flows through the same
 * wt_on_stream_data/wt_on_datagram/wt_on_stream_reset/wt_on_session_close
 * callbacks as a WebTransport session (wired_server_session_is_raw tells
 * them apart). alpn is a view into the static raw_alpns configuration.
 * @param app_ctx opaque context registered alongside this callback
 * @param s the connection's implicit session
 * @param alpn the negotiated ALPN protocol id, e.g. "moqt-19" */
typedef void (*wired_rawq_on_session)(
    void* app_ctx, wired_wt_session* s, wired_span alpn);

/** draft-ietf-webtrans-http3-16 SS3.2 (WTH3-016/WTH3-018): the app's verdict
 * for one Extended CONNECT's :authority/:path, filled in by a registered
 * wired_wt_resource_check before the session is established.
 * status == 0 (the caller-zeroed default) means "resource recognized,
 * proceed to the normal Origin-check/session-establish path" -- a callback
 * that leaves every field at its zeroed default therefore accepts every
 * resource, matching the pre-callback behavior. A non-zero status short-
 * circuits establishment and is sent verbatim instead: 405 for "no
 * WebTransport server at this :authority/:path" (WTH3-016 -- -15
 * recommended 404, -16 changed the recommendation to 405), or a 3xx to
 * redirect (WTH3-018), in which case location/location_len name the
 * Location response header's value (ignored for any other status). */
typedef struct {
  u16       status;       /**< 0 = accept; else the status to send instead */
  const u8* location;     /**< Location header value, only for a 3xx status */
  usz       location_len; /**< bytes at location */
} wired_wt_resource_decision;

/** draft-ietf-webtrans-http3-15 SS3.2: app-facing resource lookup for one
 * Extended CONNECT, called before Origin verification/session establishment.
 * authority/path are views into per-call scratch, not valid past the call.
 * out is caller-zeroed before the call (a callback that never touches it
 * accepts the resource, see wired_wt_resource_decision's own doc).
 * @param app_ctx opaque context registered alongside this callback
 * @param authority the Extended CONNECT's :authority value
 * @param path the Extended CONNECT's :path value
 * @param out the verdict to fill in */
typedef void (*wired_wt_resource_check)(
    void*                       app_ctx,
    wired_span                  authority,
    wired_span                  path,
    wired_wt_resource_decision* out);

/** Per-step application hook (wired_srvrun_opt.on_step).
 * @param ctx opaque context registered alongside this callback
 * @param now_ms the loop's monotonic clock at this step */
typedef void (*wired_srvrun_on_step)(void* ctx, u64 now_ms);

/** A received datagram that is not QUIC's (wired_srvrun_opt.on_udp).
 * @param ctx opaque context registered alongside this callback
 * @param now_ms the loop's monotonic clock, the one on_step gets
 * @param from the sender: an IPv6 address, or an IPv4 one as v4-mapped
 *   \::ffff:a.b.c.d (wired_udp_addr4_be reads it); port_be is in network
 *   byte order. Not authenticated: anyone can write any source address.
 *   Valid for the call, copy it to answer later.
 * @param dg the datagram, at least one byte; the hook may write into it
 *   (e.g. decrypt in place). Valid for the call. */
typedef void (*wired_srvrun_on_udp)(
    void* ctx, u64 now_ms, const sockaddr* from, wired_mspan dg);

/** Most response header fields one wired_http_handler round may set. */
#define WIRED_HTTP_MAX_FIELDS 8

/** One response header field line: lowercase name and value views
 * (RFC 9114 4.2). Both must stay valid after the handler returns (static
 * or ctx-owned storage): they are encoded once the call is over. */
typedef qpack_field wired_http_field;

/** One request/response exchange handed to a wired_http_handler. The
 * caller zeroes every out-member before each call, so a handler that sets
 * nothing answers a body-less 200, exactly like a 7-argument handler.
 *
 * Validated after the first round (offset == 0); any violation answers
 * 500 instead, with none of the handler's fields and a short text/plain
 * explanation for its body (none for HEAD): status in 100-199 (101
 * included), below 100 or above 599; field_count above
 * WIRED_HTTP_MAX_FIELDS (a 9th field is rejected, never silently dropped);
 * a field name that is not a token (RFC 9110 5.1: empty, SP, ':', CTL or
 * non-ASCII), carries an uppercase letter, or names a connection-specific
 * field (RFC 9114 4.2); a name used twice (or content-type alongside
 * content_type) unless the field is list-based or set-cookie (RFC 9110
 * 5.3); CR, LF or NUL in a value or CR/LF in content_type
 * (RFC 9110 5.5); more than
 * WIRED_HTTP_FIELD_BYTES_MAX name+value+content_type bytes in total.
 * 204 and 304 never carry content (RFC 9110 15.3.5 / 15.4.5): the body is
 * dropped and HEADERS ends the stream.
 *
 * The SDK appends its own content-length (the DATA length; not for
 * 204/304, HEAD or a 2xx to CONNECT, RFC 9110 8.6) and date (IMF-fixdate,
 * RFC 9110 6.6.1) after the handler's fields, unless the handler set
 * that field itself. */
typedef struct {
  /** the decoded request; its views are not valid past the call */
  const wired_h3reqdrive_req* req;
  /** response body bytes already delivered by prior rounds */
  u64 offset;
  /** receives this round's response body bytes (see wired_srvloop_handler)
   */
  wired_obuf* body;
  /** response status; 0 means 200 (first round only) */
  u16 status;
  /** static NUL-terminated content-type, or 0 to omit (first round only) */
  const char* content_type;
  /** extra response header fields, in order (first round only) */
  wired_http_field fields[WIRED_HTTP_MAX_FIELDS];
  /** entries used in fields */
  usz field_count;
  /** set to 1 to request another round (see wired_srvloop_handler) */
  int more;
  /** full body length if known, first round only (see
   * wired_srvloop_handler) */
  u64 total_size;
  /** RFC 9846 4.5.1: the client's verified end-entity certificate DER
   * under client authentication (wired_srvboot_id.client_auth), empty
   * when none was verified; first round only, valid for the call */
  wired_span peer_cert;
  /** the client's address as the socket names it, of a multipath connection
   * that of the path the server sends on; all zero when unknown. First round
   * only */
  sockaddr peer;
} wired_http_exchange;

/** Upper bound on the summed name, value and content_type bytes of one
 * response's header fields, so the framed HEADERS always fits the response
 * row's header room. */
#define WIRED_HTTP_FIELD_BYTES_MAX 384

/** Build (a round of) the response for a decoded request: like
 * wired_srvloop_handler, but able to choose the status and add response
 * header fields (see wired_http_exchange).
 * @param ctx the opaque context registered alongside this callback
 * @param x the exchange to fill in
 * @return 1 to send x->body, 0 for a body-less response */
typedef int (*wired_http_handler)(void* ctx, wired_http_exchange* x);

/** The application's request responder: the callback and its opaque context,
 * registered on the loop as a pair (wired_srvloop_set_handler takes the same
 * pair). Example, answering a redirect:
 * @code
 * static int on_http(void* ctx, wired_http_exchange* x) {
 *   static const u8 n[] = "location", v[] = "/new";
 *   (void)ctx;
 *   x->status    = 302;
 *   x->fields[0] = (wired_http_field){wired_span_of(n, sizeof n - 1),
 *                                     wired_span_of(v, sizeof v - 1)};
 *   x->field_count = 1;
 *   return 0;
 * }
 * wired_srvrun_handler h = {0, 0, on_http, 0};
 * @endcode */
typedef struct {
  wired_srvloop_handler cb;  /**< the response-body builder callback */
  void*                 ctx; /**< opaque context passed back to cb / http */
  /** status- and header-aware responder; when set it is used instead of
   * cb (0 keeps cb) */
  wired_http_handler http;
  /** streams each request body here before the responder runs (see
   * wired_srvloop_on_body for the sequencing); 0 buffers the body whole
   * into req->body, up to one request window */
  wired_srvloop_on_body on_body;
  /** told when a body streaming to on_body ends without fin (see
   * wired_srvloop_on_body_abort); 0 to ignore */
  wired_srvloop_on_body_abort on_body_abort;
} wired_srvrun_handler;

/* wired_srvrun_obs.cc_algo values, equal to the transport's CC_ALGO_*
 * (checked in srvrun_impl_wt2.h). */
/** wired_srvrun_obs.cc_algo: RFC 9438 CUBIC. */
#define WIRED_CC_ALGO_CUBIC 1
/** wired_srvrun_obs.cc_algo: BBR. */
#define WIRED_CC_ALGO_BBR 2
/** wired_srvrun_obs.cc_algo: RFC 9002 7 NewReno. */
#define WIRED_CC_ALGO_NEWRENO 3

/** Optional debug-log file paths, each 0 to disable (the default): a qlog
 * (RFC 9002-shaped packet_sent/packet_received events, JSON-SEQ framed) and an
 * NSS key log (SSLKEYLOGFILE format) for decrypting a capture in Wireshark.
 * cert_path/key_path, when both set, enable certificate hot reload on SIGHUP
 * (re-reads the same PEM pair id was built from); 0 (either) disables it. */
typedef struct {
  const char* qlog_path;   /**< qlog file path, or 0 to disable */
  const char* keylog_path; /**< NSS key log file path, or 0 to disable */
  const char* cert_path;   /**< cert.pem path, or 0 to disable SIGHUP reload */
  const char* key_path;    /**< key.pem path, or 0 to disable SIGHUP reload */
  /** WIRED_CC_ALGO_* for fresh connections. 0, or any value naming no
   * algorithm, selects the build's default (WIRED_CC_ALGO_DEFAULT in
   * srvrun_impl_wt2.h -- Cubic unless the build overrides it). */
  int cc_algo;
} wired_srvrun_obs;

/** The complete server event loop: bind a UDP socket on `port`, then forever
 * receive datagrams and drive them — a fresh client Initial cold-starts a
 * connection (wired_srvboot_accept), any later datagram steps the live loop
 * (wired_srvloop_step) — sealing every reply straight back. `id` is the fixed
 * server identity, `h` the application's request responder. This owns the
 * socket and blocks in recvfrom, the sanctioned socket-owning layer over the
 * socket-free srvboot/srvloop core. RFC 9000 7: one connection at a time, in
 * arrival order.
 *
 * Graceful shutdown (RFC 9114 5.2): installs a SIGTERM handler before
 * serving. On receipt, new connections stop being accepted, GOAWAY is sent
 * once to every live connection, and the process exits once every connection
 * has drained or a bounded grace period elapses.
 * ponytail: a SIGTERM delivered before this handler is installed (a narrow
 * startup race) falls back to the default action (immediate exit, no
 * GOAWAY) — acceptable for a demo; a process supervisor should signal only
 * after observing the "listening" log line.
 *
 * Certificate hot reload (SIGHUP): when obs.cert_path/key_path are both set,
 * installs a SIGHUP handler; on receipt, re-reads and re-decodes the PEM pair
 * and updates the run's identity (chain/chain_count/cert_seed only) so every
 * connection cold-started afterward uses the new material. A connection
 * already past its handshake never re-reads it, so a reload never disturbs
 * it. A reload that fails to read or decode the new PEM pair leaves the
 * previous identity in place.
 *
 * The run copies *id (its keys, ids, certificate chain and raw_alpns) and
 * obs's paths into its own storage at start and never reads the caller's
 * memory again, so they may live on the caller's stack. Larger than that
 * storage refuses the run: a chain of more than TLS_CERT_CHAIN_MAX entries
 * or 16384 DER bytes, a raw_alpns list of 512 bytes or more, a path of
 * 4096 bytes or more.
 * @param port UDP port to bind
 * @param id the fixed server identity, copied at start
 * @param h the application's request responder
 * @param obs optional qlog/keylog file paths and cert reload paths, each 0
 *   to disable
 * @return 0 if the ticket/Retry seed draw fails (srvkeys), id or obs does
 *   not fit the run's own storage, or the socket cannot be opened or bound;
 *   otherwise runs until shutdown completes (SIGTERM) or the process is
 *   killed. */
int wired_server_run(
    u16                  port,
    wired_srvboot_id*    id,
    wired_srvrun_handler h,
    wired_srvrun_obs     obs);

/** The identity the calling worker's run is serving: its own copy of the id
 * it was started with, updated by a SIGHUP certificate reload. Valid from a
 * hook the run calls (on_step, a handler) until the run returns, under
 * wired_server_run(_opt) and the threads driver's workers; a run on an env
 * of the caller's own (wired_srvrun_serve_env) must have called
 * wired_srvrun_broadcast_register first, or this names g_srvrun_env's.
 * @return the run's identity; never 0 */
const wired_srvboot_id* wired_server_run_id(void);

/** wired_srvrun_opt.path_policy: the path with the lowest RTT whose window has
 * room, so a large transfer spills over to the others. */
#define WIRED_PATH_POLICY_RTT 0
/** wired_srvrun_opt.path_policy: one path at a time, another only when it
 * fails. */
#define WIRED_PATH_POLICY_FAILOVER 1

/** Opt-in polling-driver knobs, both off (0) by default so
 * wired_server_run's behavior is unchanged.
 * views: wt_protocols=caller, qmux_alpns=caller, qmux_ws_path=caller,
 * qmux_post_path=caller */
typedef struct {
  int busy_poll; /**< 1: MSG_DONTWAIT spin loop instead of blocking poll(2) */
  int so_busy_poll_us; /**< >0: also enable SO_BUSY_POLL (microseconds).
                        * Independent of busy_poll; a no-op on a kernel/driver
                        * without CONFIG_NET_RX_BUSY_POLL support. */
  /** draft-ietf-webtrans-http3-15 SS4: app-facing WebTransport datagram
   * delivery, 0 to disable (the default) — a 0 callback makes the per-step
   * drain of received QUIC DATAGRAMs a no-op consume (the queue still empties,
   * nothing is delivered). */
  wired_wt_on_datagram wt_on_datagram;
  void* wt_datagram_ctx; /**< opaque ctx passed to wt_on_datagram */
  /** draft-ietf-webtrans-http3-15 4.3: app-facing WebTransport bidi/uni
   * stream-data delivery, 0 to disable (the default) — a 0 callback makes the
   * per-step delta-delivery of reassembled WT stream bytes a no-op (reassembly
   * and offer_stream association still happen, nothing is delivered). */
  wired_wt_on_stream_data wt_on_stream_data;
  void* wt_stream_data_ctx;  /**< opaque ctx passed to wt_on_stream_data */
  int   so_prefer_busy_poll; /**< 0 = disabled (default); 1 = also enable
                              * SO_PREFER_BUSY_POLL (requires so_busy_poll_us > 0
                              * to have kernel effect, see srvrun.c's guard). */
  int so_busy_poll_budget;   /**< > 0: also enable SO_BUSY_POLL_BUDGET with this
                              * packet budget; 0 = disabled (default). */
  /** SET direction only. -1 = disabled (the default) -- a dedicated
   * sentinel, not 0, because CPU 0 is itself a valid target and there is no
   * natural "0 means off" value here (unlike so_busy_poll_us/
   * so_busy_poll_budget, where 0 already means "no budget"). >= 0: also
   * enable SO_INCOMING_CPU with this CPU number. */
  int incoming_cpu;
  /** 0 (the default) = unchanged UDP socket path;
   * non-0 = an already-open AF_XDP driver (wired_srvxdp_open), routing recv
   * and send through it instead. The UDP socket from `port` is still bound
   * (port reservation + PASS-frame absorption via the BPF filter's
   * fallback), so cfg->fd stays valid either way. */
  wired_srvxdp* xdp;
  /** 0 (the default) = install SIGTERM/SIGHUP as wired_server_run always has;
   * 1 = skip signal installation entirely. Set this when running more than
   * one wired_srvrun_serve_env instance in the same process (e.g. one per
   * thread) -- only one of them may own the process-wide signal handlers. */
  int no_signal_handlers;
  /** Worker core-routing: this worker's own core/queue index (>= 0),
   * masked into the leading byte of every SCID it generates
   * (ncid_route_encode) so a packet reaches its worker after a connection
   * migrates -- the AF_XDP receive path forwards it under xdp->route_key
   * when xdp is set (srvxdp_fwd.c), or the multi-worker UDP reuseport
   * program steers it under srvsteer's key when the
   * driver activated steering (srvsteer_open; with steering inactive no
   * core id is embedded). -1 (the default, a sentinel like incoming_cpu
   * since core 0 is itself valid) embeds the xdp socket's own queue_id in
   * XDP mode. A non-negative value always also salts this worker's
   * stateless-reset key (RFC 9000 10.3.2, srvrun_pin_reset_seed). */
  int core_id;
  /** WebTransport subprotocol negotiation (draft-ietf-webtrans-http3-15
   * SS3.4): the server's own supported subprotocols as a space-separated
   * string, 0 to disable (the default) -- with 0, an Extended CONNECT's
   * wt-available-protocols offer is ignored and the 2xx carries no
   * wt-protocol header, exactly the pre-negotiation behavior. Copied at
   * start (under 512 bytes, or the run is refused). */
  const char* wt_protocols;
  /** Session-established notification, 0 to disable (the default) -- called
   * once per accepted Extended CONNECT, after its 2xx response is built,
   * with the session's :path and the negotiated subprotocol (empty span when
   * none was negotiated). A QMux session over WebSocket (qmux_ws_path)
   * reaches it too, with the GET request-target (path and query) and the
   * native moqt-NN; QMux over TLS/TCP reaches raw_on_session. */
  wired_wt_on_session wt_on_session;
  void*               wt_session_ctx; /**< opaque ctx passed to wt_on_session */
  /** RFC 9000 8.1.2: 1 = answer every tokenless Initial with a stateless
   * Retry and only accept Initials presenting a valid Retry token (the
   * quic-interop-runner retry testcase's server mode). 0 (the default) =
   * accept directly, never send Retry -- the RFC's own recommendation
   * (Retry costs every client a round trip; use it under load). The
   * default is safe against a spoofed source address even with 0-RTT
   * (RFC 9001 4.6.1): no 1-RTT response byte leaves before the client's
   * Finished verifies, which per RFC 9000 8.1 validates the address, and
   * everything sent before that (the boot flight) is bound by the 3x
   * anti-amplification budget. */
  int force_retry;
  /** draft-ietf-webtrans-http3-16 SS3.2: app-facing :authority/:path
   * resource lookup, 0 to disable (the default) -- with 0, every recognized
   * WebTransport Extended CONNECT proceeds straight to Origin verification/
   * session establishment, exactly the pre-callback behavior (WTH3-016's
   * 405 and WTH3-018's 3xx are both opt-in through this callback). */
  wired_wt_resource_check wt_resource_check;
  void* wt_resource_ctx; /**< opaque ctx passed to wt_resource_check */
  /** draft-ietf-webtrans-http3-15 4.4 (WTH3-040): app-facing WT stream-reset
   * delivery, 0 to disable (the default) -- a 0 callback makes a received
   * RESET_STREAM/STOP_SENDING on a WT bidi/uni stream a no-op consume (the
   * stream's slot is still torn down, nothing is delivered). */
  wired_wt_on_stream_reset wt_on_stream_reset;
  void* wt_stream_reset_ctx; /**< opaque ctx passed to wt_on_stream_reset */
  /** Session-ended notification, 0 to disable (the default) -- called once
   * per WT session when it ends server-side (CONNECT stream close, flow
   * violation, WT_CLOSE_SESSION, or whole-connection teardown). See
   * wired_wt_on_session_close's doc for the pointer-reuse hazard this
   * exists to close. */
  wired_wt_on_session_close wt_on_session_close;
  void* wt_session_close_ctx; /**< opaque ctx passed to wt_on_session_close */
  /** Per-step application hook, 0 to disable (the default): called once
   * per event-loop step after that step's receive/serve work, with the
   * loop's own monotonic clock (ms). Runs inside the loop, so every
   * wired_server_wt_* send API may be called from it. While a hook is
   * registered the loop never blocks without a timeout: it keeps the
   * bounded SRVRUN_PTO_MS poll cadence, so the hook fires at least every
   * SRVRUN_PTO_MS (25 ms) whether or not any connection is live or any
   * traffic flows. There is no upper bound on the rate: traffic wakes the
   * loop, and so does a connection's own timer or pacer, up to about 1000
   * times a second -- pace by now_ms, never by counting calls. */
  wired_srvrun_on_step on_step;
  void*                on_step_ctx; /**< opaque ctx passed to on_step */
  /** draft-ietf-webtrans-http3-15 SS3.1 / RFC 6454: app-facing Origin
   * verdict for one WebTransport Extended CONNECT, 0 to disable (the
   * default, which accepts every well-formed Origin). Called after
   * wt_resource_check accepted and before the session is established:
   * return 1 to proceed, 0 to answer 403 with no session. origin is the
   * request's origin header (an empty span when the CONNECT carries none);
   * authority is its :authority. Both are views not valid past the call. */
  int (*wt_origin_check)(void* ctx, wired_span origin, wired_span authority);
  void* wt_origin_ctx; /**< opaque ctx passed to wt_origin_check */
  /** Peer WT_DRAIN_SESSION notification, 0 to disable (the default, which
   * consumes the capsule silently). See wired_wt_on_session_draining. */
  wired_wt_on_session_draining wt_on_session_draining;
  void* wt_session_draining_ctx; /**< opaque ctx passed to it */
  /** Raw-QUIC implicit-session notification, 0 to disable (the default).
   * See wired_rawq_on_session. Only fires for connections whose ALPN came
   * from wired_srvboot_id.raw_alpns. */
  wired_rawq_on_session raw_on_session;
  /** opaque ctx passed to raw_on_session */
  void* raw_session_ctx;
  /** RFC 9221 5.1: DATAGRAM priority relative to streams. 0 (the default)
   * = each send pass sends stream data first and queued DATAGRAMs after it;
   * 1 = queued DATAGRAMs first. When the congestion window cannot hold
   * both, the one sent second waits, queued, for a later pass (RFC 9221
   * 5.4). Neither starves the other: the oldest DATAGRAM that has waited
   * max(2 * smoothed RTT, 25 ms), or stream data that has waited max(2 *
   * smoothed RTT, 800 ms), goes next, as soon as the window has room for its
   * packet and the pacer allows it. For a stream that is one packet, of the
   * most urgent stream that can send. So with 1 and DATAGRAMs that fill the
   * window, the streams get about one packet every 800 ms, and the DATAGRAMs
   * stop for as long as its room takes to open. */
  int datagram_first;
  /** RFC 9000 17.4: 1 disables the latency spin bit on every connection
   * (an administrator's global switch; each packet then carries a random
   * value per peer ID). 0, the default, keeps it on except for the random
   * 1 in 8 paths / peer IDs that opt out on their own. */
  int spin_off;
  /** Credit-returned notification for a refused server-initiated WT open,
   * 0 to disable (the default). See wired_wt_on_stream_credit. */
  wired_wt_on_stream_credit wt_on_stream_credit;
  void* wt_stream_credit_ctx; /**< opaque ctx passed to it */
  /** IPv4 address a.b.c.d every UDP listening socket binds (--bind), so
   * replies leave from it (e.g. Fly.io's fly-global-services address).
   * All zero, the default, binds the dual-stack wildcard ::. The
   * preferred-address listener binds it too, so set it equal to pref_v4.
   * The AF_XDP driver (--ifindex) ignores it. */
  u8 bind_ipv4[4];
  /** 1 (--no-df) clears the IPv4 DF bit on every UDP listening socket
   * (IP_PMTUDISC_DONT) and pins each connection's PLPMTU at BASE_PLPMTU
   * (1200-byte UDP payload, a 1228-byte IPv4 packet; no DPLPMTUD probes).
   * An opt-in deviation from RFC 9000 14 (DF MUST be set if possible, no
   * IP fragmentation): on a path whose MTU is under 1228 bytes, it RELIES
   * on IP fragmentation. For a path that silently drops large DF datagrams
   * with no ICMP back (Fly.io's UDP egress drops them from ~1167 bytes, so
   * a 1200-byte Initial never arrived). The AF_XDP driver writes DF
   * itself, so --no-df with --ifindex is a usage error. 0, the default,
   * keeps DF set. */
  int no_df;
  /** A second UDP port to listen on (bound like port, including
   * bind_ipv4); 0, the default, opens none. A connection that arrives on
   * it replies through it and reads as aux (wired_server_wt_aux), so an
   * app can serve two audiences from one run. Not with AF_XDP (xdp): the
   * run is refused. Single-process runs only. */
  u16 aux_port;
  /** The aux listener's share of the connection slots, 1 to
   * WIRED_CONNTABLE_CAP - 1 when aux_port is set (the run is refused
   * otherwise); the main listener keeps the rest. A listener whose share
   * is full refuses (or evicts within its share for) a new Initial, and
   * an aux connection holds at most one WebTransport session. */
  u16 aux_conns;
  /** draft-ietf-quic-qmux-02: a TCP port served beside the UDP port,
   * always on the wildcard :: (bind_ipv4 is UDP only); 0, the default,
   * opens none. One TCP side per process and only with the poll(2)
   * driver: the run is refused while another run's TCP side is active,
   * with busy_poll or with xdp. So pass it to a single-env run only -- not
   * with srvthreads (every env after the first refuses its whole run) nor
   * srvworkers (children fail the bind). */
  u16 qmux_port;
  /** Bound on TCP connections still in their handshake; 0 means
   * QXSRV_PENDING_DEFAULT, values above QXSRV_MAX_CONNS / 2 are clamped.
   * A connection over the bound is closed at accept. */
  u16 qmux_pending_max;
  /** TLS handshake deadline after accept in ms; 0 means 10000. */
  u32 qmux_hs_timeout_ms;
  /** Deadline for the peer's first QX_TRANSPORT_PARAMETERS in ms; 0 means
   * 10000. */
  u32 qmux_tp_timeout_ms;
  /** Space-separated TLS ALPN ids the TCP side selects, in server order,
   * e.g. from wired_moqt_qx_alpns; 0 refuses every connection (alert 120,
   * no_application_protocol). Each moqt-NNqx id reaches raw_on_session
   * as moqt-NN (draft-ietf-quic-qmux-02 8.1); any other id fails the
   * start. */
  const char* qmux_alpns;
  /** draft-lcurley-qmux-websocket-01: the path a WebSocket upgrade on the
   * TCP side must name (e.g. "/moq"; a query is ignored), 0 (the default)
   * for none. When set, http/1.1 joins the TCP ALPN set and is assumed
   * for a ClientHello without ALPN; the Sec-WebSocket-Protocol
   * qmux-02.moqt-NN then reaches wt_on_session (the GET request-target
   * as path, moqt-NN as protocol), or raw_on_session as moqt-NN when
   * wt_on_session is 0, and wt_origin_check (when set) gets the
   * normalized Origin. */
  const char* qmux_ws_path;
  /** The path an HTTP/1.1 POST on the TCP side must name (e.g. "/rtc"; a
   * query is ignored), with on_post its handler; either 0 (the default)
   * serves none. When set, http/1.1 joins the TCP ALPN set as for
   * qmux_ws_path. The body needs a Content-Length of at most
   * H1POST_BODY_MAX and arrives within H1POST_BODY_TIMEOUT_MS;
   * qmux_pending_max bounds the POSTs in progress. wt_origin_check (when
   * set) gets the normalized Origin first, 403 when it refuses; only an
   * Origin it accepted is echoed as Access-Control-Allow-Origin. The
   * connection closes after the answer. */
  const char*   qmux_post_path;
  wired_post_fn on_post;     /**< answers a POST to qmux_post_path */
  void*         on_post_ctx; /**< opaque ctx passed to on_post */
  /** draft-kazuho-httpbis-http3-over-qmux-00: 1 adds h3qx-02 (HTTP/3
   * over QMux; the id is self-defined for draft-ietf-quic-qmux-02) to
   * the TCP ALPN set. Such a connection serves HTTP/3 requests through
   * this run's wired_srvrun_handler.http; without that handler every
   * request is answered 501. Only meaningful with qmux_port. */
  int qmux_h3;
  /** WIRED_PATH_POLICY_*: which path carries stream data and DATAGRAMs on a
   * connection with several (wired_srvboot_id.max_paths). 0, the default, is
   * WIRED_PATH_POLICY_RTT. A path the client declares a backup is used only
   * while no other one answers. */
  u8 path_policy;
  /** Datagrams on `port` that are not QUIC's (RFC 9443 2, RFC 7983 7), 0 to
   * disable (the default, which leaves every received byte to QUIC). Called
   * with each datagram whose first byte has the QUIC Bit (0x40) clear,
   * before any QUIC processing: the STUN (0-3), DTLS (20-63) and RTP/RTCP
   * (128-191) classes, and the unassigned rest of 0-63, which the hook has
   * to drop. First bytes 64-127 and 192-255 stay QUIC's.
   *
   * Answer with wired_server_udp_send. All a received datagram proves is
   * that someone sent it: a protocol served here needs its own address
   * validation, and until then must not answer with more than it received.
   *
   * A set hook withdraws the grease_quic_bit transport parameter (RFC 9287
   * 3, wired_srvboot_id.no_grease_quic_bit), since a client that saw it may
   * clear the bit and its packets would go to the hook. A client that got
   * the parameter in an earlier run without the hook may do so for up to 7
   * days on a connection it starts with that run's token (RFC 9287 3.1); it
   * then gets no answer.
   *
   * Only `port` is covered, not aux_port nor a preferred-address socket.
   * The hook runs inside the loop, so every wired_server_* send API may be
   * called from it. With several workers (srvworkers, srvthreads, AF_XDP
   * queues) it runs on the worker that received the datagram, and nothing
   * keeps one peer on one worker: the workers' steering reads the bytes
   * where a QUIC packet has its connection ID. Serve such peers from a
   * single-worker run. */
  wired_srvrun_on_udp on_udp;
  void*               on_udp_ctx; /**< opaque ctx passed to on_udp */
} wired_srvrun_opt;

/** Same as wired_server_run, plus opt-in polling-driver behavior. `opt` must
 * not be 0; wired_server_run itself passes an opt with every knob at its
 * disabled default (all-zero except incoming_cpu, which is -1; see
 * wired_srvrun_opt) so its behavior is byte-identical to before this was
 * added.
 * @param port UDP port to bind
 * @param id the fixed server identity; updated in place on a SIGHUP reload
 * @param h the application's request responder
 * @param obs optional qlog/keylog file paths and cert reload paths, each 0
 *   to disable
 * @param opt busy_poll / so_busy_poll_us knobs, see wired_srvrun_opt
 * @return same as wired_server_run, and also 0 (only a WIRED_DEBUG build logs
 *   the reason) when opt sets a
 *   WebTransport or raw-QUIC session callback (wt_on_session,
 *   wt_on_stream_data, wt_on_datagram, raw_on_session) while
 *   id->max_datagram_frame_size is 0: draft-ietf-moq-transport-22 6.2 and
 *   draft-ietf-webtrans-http3 3.1 require QUIC DATAGRAM on such a
 *   connection. */
int wired_server_run_opt(
    u16                     port,
    wired_srvboot_id*       id,
    wired_srvrun_handler    h,
    wired_srvrun_obs        obs,
    const wired_srvrun_opt* opt);

/** Whether a run accepts this configuration; a WIRED_DEBUG build logs the
 * reason when it does not. Every run checks it itself. A fan-out calls it
 * before it starts workers that would all refuse.
 * @param id the server identity
 * @param opt the run options (opt->xdp is not read)
 * @param xdp non-0 when the run is to use AF_XDP
 * @return 1 when it is accepted, 0 when not */
int wired_srvrun_config_ok(
    const wired_srvboot_id* id, const wired_srvrun_opt* opt, int xdp);

/** Send one datagram that is not QUIC's from the run's own `port` (the
 * other half of wired_srvrun_opt.on_udp). Callable only from inside the
 * server's own loop: from on_udp, on_step, or any other hook. It leaves
 * through the run's UDP socket, without the ECN mark QUIC's packets carry
 * (RTP may use ECN only once negotiated, RFC 6679), or through the AF_XDP
 * driver when the run uses one; that driver only reaches an address it has
 * received from. Nothing is queued, paced or resent. The Don't Fragment bit is
 * set unless wired_srvrun_opt.no_df is, so keep dg at or below 1200 bytes.
 * @param to the destination, usually a copy of the address on_udp got
 * @param dg the datagram
 * @return 1 when it was handed to the kernel or the driver; 0 when that
 *   failed (it is dropped), when dg is empty, or when the calling thread's
 *   run is not serving */
int wired_server_udp_send(const sockaddr* to, wired_span dg);

/** Byte size of one wired_srvrun_env instance, for a caller allocating one
 * (statically, or via an SDK-external allocator) to pass to
 * wired_srvrun_env_init / wired_srvrun_serve_env. The memory must be
 * private anonymous (static storage or MAP_PRIVATE|MAP_ANONYMOUS): a
 * released slot's pages are returned with MADV_DONTNEED and are assumed
 * to read back as zero, which a shared or file-backed mapping breaks. */
usz wired_srvrun_env_size(void);

/** Zero-initialize env (its connection table, response/rx storage, and
 * pacing scratch) before its first use with wired_srvrun_serve_env. */
void wired_srvrun_env_init(wired_srvrun_env* env);

/** draft-ietf-webtrans-http3-15 SS8: WebTransport feature-usage totals for
 * one env, monotonic since wired_srvrun_env_init -- the operational
 * visibility the draft asks servers to keep for anomaly detection. */
typedef struct {
  u64 sessions;  /**< Extended CONNECT sessions established */
  u64 streams;   /**< incoming WT bidi/uni streams offered to a session */
  u64 datagrams; /**< HTTP Datagrams received for a session */
  /** queued HTTP Datagrams a full send ring dropped for another
   * connection's (wired_server_wt_send_datagram_to): never sent */
  u64 datagrams_evicted;
  /** Initial datagrams on wired_srvrun_opt.aux_port refused because that
   * listener's share was full (or a shutdown was draining) -- a client
   * retrying its Initial counts once per datagram, not per connection */
  u64 aux_refused;
} wired_srvrun_wt_usage;

/** 1 when s's connection arrived on wired_srvrun_opt.aux_port, 0 when it
 * arrived on the main port or s resolves to no live connection.
 * @param s the session */
int wired_server_wt_aux(wired_wt_session* s);

/** Snapshot env's WebTransport usage counters into *out.
 * @param env the loop instance (the process-wide one for wired_server_run
 *   callers is not addressable; use wired_srvrun_serve_env's)
 * @param out receives the totals */
void wired_srvrun_env_wt_usage(
    const wired_srvrun_env* env, wired_srvrun_wt_usage* out);

/** wired_srvrun_env_wt_usage of the env the calling loop drives (the
 * process-wide one for wired_server_run callers). Callable from inside the
 * server's own loop, or from its thread once the run returned.
 * @param out receives the totals */
void wired_server_wt_usage(wired_srvrun_wt_usage* out);

/** Same as wired_server_run_opt, but driven off caller-owned `env` instead
 * of the SDK's single process-wide instance -- lets a caller run more than
 * one independent server loop in the same process (e.g. one per thread, each
 * with its own env and its own bound port). Set opt->no_signal_handlers=1
 * for every instance but one, since SIGTERM/SIGHUP are process-wide.
 * @param env caller-owned state, sized wired_srvrun_env_size() and
 *   initialized with wired_srvrun_env_init before the first call
 * @param port UDP port to bind
 * @param id the fixed server identity; updated in place on a SIGHUP reload
 * @param h the application's request responder
 * @param obs optional qlog/keylog file paths and cert reload paths, each 0
 *   to disable
 * @param opt busy_poll / so_busy_poll_us / no_signal_handlers knobs
 * @return same as wired_server_run_opt. On return the run's sockets are
 *   closed, so the port is free for a later run in the same process. */
int wired_srvrun_serve_env(
    wired_srvrun_env*       env,
    u16                     port,
    wired_srvboot_id*       id,
    wired_srvrun_handler    h,
    wired_srvrun_obs        obs,
    const wired_srvrun_opt* opt);

/** The process-wide graceful-shutdown word (RFC 9114 5.2): 0 until a
 * shutdown is requested, then monotonically 1 (never reset outside test
 * teardown). Every wired_srvrun_serve_env/wired_server_run loop in the
 * process polls this once per iteration (srvrun.c's srvrun_shutdown_requested)
 * to stop accepting new connections and start draining live ones -- the same
 * word wired_sigterm_install's default handler sets. A caller running its
 * own multi-threaded fan-out over wired_srvrun_serve_env (one instance per
 * thread, wired_srvrun_opt.no_signal_handlers=1 on every instance but the
 * one installing signals) uses the returned pointer to both observe the
 * word (e.g. a timed futex wait) and set it (e.g. from its own signal
 * handler), so every thread's loop sees the same 0->1 transition without a
 * separate flag to keep in sync.
 * @return pointer to the shared shutdown word; never 0 */
int* wired_srvrun_shutdown_word(void);

/** RFC 9221 5 / draft-ietf-webtrans-http3-15 SS4: broadcast data as a QUIC
 * DATAGRAM to every connection with an active WebTransport session (queued
 * for each such connection's own next step, same single-slot last-writer-
 * wins contract as this SDK's per-connection DATAGRAM queue). Typically
 * called from inside a wired_wt_on_datagram callback to fan a received
 * message out to every other participant (e.g. a chat app) — that callback
 * has no handle to the connection table itself, so this is the only way to
 * reach connections other than the one that just received data.
 * Callable only from inside the server's own loop (i.e. from a callback);
 * this SDK's server loop is single-threaded and this call is neither
 * signal-safe nor thread-safe.
 * @param data payload to broadcast; must fit the per-connection DATAGRAM cap
 * @return 1 if queued for every active WT session, 0 if data exceeds the cap
 *
 * Threaded fan-out: a caller running inside a srvthreads worker (registered
 * via wired_srvrun_broadcast_register) is fanned out into ITS OWN
 * registered env -- srvthreads gives every worker its own connection
 * table, so the single process-wide g_srvrun_env would be empty/unused for
 * a registered worker and reach no one. With 2 or more workers registered,
 * the payload is also pushed into every OTHER registered worker's inbox row
 * (wired_srvinbox_push) so each one's own wired_srvrun_serve_env loop
 * delivers it to its own WT sessions on a later step (srvrun.c drains the
 * calling worker's inbox row once per step). An unregistered caller (the
 * default, single-process wired_server_run(_opt) or a lone
 * wired_srvrun_serve_env instance) fans out directly to the single
 * g_srvrun_env. */
int wired_server_broadcast_datagram(wired_span data);

/** wired_server_broadcast_datagram with a priority (RFC 9221 5.1): each
 * connection's queue sends its most urgent DATAGRAM first, in call order
 * within one urgency. wired_server_broadcast_datagram uses urgency 3.
 * Copies pushed to other srvthreads workers are queued at urgency 3.
 * @param data payload to broadcast; must fit the per-connection DATAGRAM cap
 * @param urgency 0 (most urgent) to 7, the RFC 9218 urgency scale
 * @return 1 if queued, 0 if data exceeds the cap or urgency is above 7 */
int wired_server_broadcast_datagram_prio(wired_span data, u8 urgency);

/** Queue one HTTP Datagram (RFC 9297) to EVERY active WebTransport session
 * in the caller's server loop -- the burst-safe sibling of
 * wired_server_broadcast_datagram. Where that API holds one pending payload
 * per connection (a second broadcast in the same loop step overwrites the
 * first, last-writer-wins), this one queues each target into the same
 * bounded ring wired_server_wt_send_datagram_to uses, so several broadcasts
 * inside one step -- an audio burst, say -- are all delivered on the loop's
 * next step, none overwritten. Each target session's own quarter-stream-id
 * varint (RFC 9297 2.1) is prefixed at queue time and the payload is copied,
 * so it need not outlive the call. A session is a target only when its
 * connection is up, this endpoint's SETTINGS have been sent (RFC 9297 2.1),
 * and the session's CONNECT stream send side is still open (RFC 9297 2) --
 * the same gates wired_server_wt_send_datagram_to applies. Frames exceeding
 * the peer's advertised max_datagram_frame_size are dropped at send time
 * (RFC 9221 3). Callable only from inside the server's own loop (a
 * callback), same contract as wired_server_broadcast_datagram.
 *
 * Single-process only: unlike wired_server_broadcast_datagram, this API does
 * not push into the srvthreads inbox mesh -- a registered worker reaches its
 * OWN env's sessions only. Reaching other workers' sessions burst-safely
 * would also need the inbox drain path to queue into the ring (it currently
 * feeds the single-slot queue), not built yet.
 * @param data the HTTP Datagram payload (qsid prefix NOT included); each
 *   target's prefixed copy must fit a ring slot
 * @return 1 if every target session was queued (including when there is no
 *   target at all), 0 when the ring filled up or the prefixed payload
 *   exceeds a ring slot for some target */
int wired_server_broadcast_datagram_ring(wired_span data);

/** Open a new server-initiated unidirectional stream on s's connection (RFC
 * 9000 2.1: id 3 mod 4) and send the whole payload on it, closing with FIN
 * on the final slice. payload must already carry the WebTransport stream
 * signal prefix (draft-ietf-webtrans-http3-15 4.2: varint 0x54 + the CONNECT
 * stream id, wired_wtwire_signal_put) -- this SDK sends the bytes verbatim.
 * A payload up to the send slot's own staging capacity (SRVRUN_WTSEND_BUF,
 * 131072 bytes unless the build raises it; 131072 on a QMux session) is
 * COPIED: the caller's storage is free the moment the call
 * returns. Only a larger payload is held as a VIEW, and then the caller must
 * keep it alive and unmoved until every byte has been acknowledged (the send
 * slot frees itself then). Delivery is congestion/flow-control gated and paced
 * like any response stream (RFC 9000 4.1 / RFC 9002 7). Callable only from
 * inside the server's own loop (a callback), same contract as
 * wired_server_broadcast_datagram.
 * @param s the session whose connection the stream is opened on
 * @param payload the complete stream bytes, signal prefix included
 * @return the allocated stream id, or negative when s resolves to no live
 *   connection or every send slot is busy */
i64 wired_server_wt_open_uni(wired_wt_session* s, wired_span payload);

/** Same as wired_server_wt_open_uni, but a server-initiated bidirectional
 * stream (RFC 9000 2.1: id 1 mod 4; signal prefix varint 0x41).
 * @param s the session whose connection the stream is opened on
 * @param payload the complete stream bytes, signal prefix included
 * @return the allocated stream id, or negative on failure */
i64 wired_server_wt_open_bidi(wired_wt_session* s, wired_span payload);

/** Send payload on this endpoint's send direction of the client-initiated
 * bidirectional stream `stream_id` (a WebTransport data stream the client
 * opened), closing with FIN on the final slice. No prefix is added -- the
 * bytes go out verbatim, and the same view/liveness contract as
 * wired_server_wt_open_uni applies.
 * @param s the session whose connection carries the stream
 * @param stream_id the client-opened bidi stream to reply on
 * @param payload the bytes to send
 * @return 1 accepted, 0 when s resolves to no live connection or every send
 *   slot is busy */
int wired_server_wt_stream_reply(
    wired_wt_session* s, u64 stream_id, wired_span payload);

/** Same as wired_server_wt_open_uni, but WITHOUT closing the stream: no FIN
 * is sent after payload's final slice, and the stream stays open for
 * further wired_server_wt_stream_send rounds until one carries fin=1 (or
 * wired_server_wt_stream_reset aborts it). The same view/liveness contract
 * as wired_server_wt_open_uni applies to payload.
 * @param s the session whose connection the stream is opened on
 * @param payload the first round's bytes, signal prefix included
 * @return the allocated stream id, or negative on failure */
i64 wired_server_wt_open_uni_stream(wired_wt_session* s, wired_span payload);

/** Same as wired_server_wt_open_uni_stream, but a server-initiated
 * bidirectional stream (RFC 9000 2.1: id 1 mod 4; signal prefix varint
 * 0x41), its receive side pre-registered like wired_server_wt_open_bidi.
 * @param s the session whose connection the stream is opened on
 * @param payload the first round's bytes, signal prefix included
 * @return the allocated stream id, or negative on failure */
i64 wired_server_wt_open_bidi_stream(wired_wt_session* s, wired_span payload);

/** Same as wired_server_wt_stream_reply, but WITHOUT closing the stream --
 * the opening round of a reply on a client-initiated bidi stream that stays
 * open for further wired_server_wt_stream_send rounds.
 * @param s the session whose connection carries the stream
 * @param stream_id the client-opened bidi stream to reply on
 * @param payload the first round's bytes
 * @return 1 accepted, 0 on failure */
int wired_server_wt_stream_reply_open(
    wired_wt_session* s, u64 stream_id, wired_span payload);

/** Append one more round of bytes to a stream opened with wired_server_wt_
 * open_uni_stream/open_bidi_stream/stream_reply_open: payload goes out at
 * the stream's cumulative offset (RFC 9000 19.8), and fin=1 ends the stream
 * with FIN on this round's final slice, after which the send slot frees
 * itself once fully acknowledged (the one-shot opens' behavior). An
 * accepted round is COPIED into the slot's own staging (the caller's
 * storage is free the moment the call returns) and pipelines onto the wire
 * behind any earlier rounds still awaiting their ACKs -- rounds queue up to
 * the slot's staging capacity (SRVRUN_WTSEND_BUF bytes of not-yet-ACKed
 * rounds, 131072 unless the build raises it; 131072 on a QMux session), and
 * only a round that no longer fits is refused. A stream
 * whose OPENING payload was oversized (held as a view) refuses appends until
 * that view fully ACKs.
 * @param s the session whose connection carries the stream
 * @param stream_id a stream opened by one of the three calls above
 * @param payload this round's bytes; must be non-empty (the FIN rides the
 *   final slice, so a bare-FIN round has nothing to carry it)
 * @param fin 1 to end the stream after this round, 0 to keep it open
 * @return 1 accepted, negative when s resolves to no live connection,
 *   stream_id names no open send slot, payload is empty, the staging
 *   capacity is exhausted, or the session's WT_MAX_DATA limit would be
 *   exceeded */
int wired_server_wt_stream_send(
    wired_wt_session* s, u64 stream_id, wired_span payload, int fin);

/** Set the send urgency of a server-sent stream that still holds its send
 * slot (RFC 9218 2.1: 0 most urgent .. 7, default 3).
 * Each pump pass sends only from the most urgent streams that can send
 * right now; streams of equal urgency keep sharing the pass in turn. The
 * setting lasts until the stream's send slot is released.
 * @param s the session whose connection carries the stream
 * @param stream_id a stream holding an open send slot
 * @param urgency 0..7, lower is more urgent
 * @return 1 applied, negative when urgency is above 7, s resolves to no
 *   live connection, or stream_id names no open send slot */
int wired_server_wt_stream_priority(
    wired_wt_session* s, u64 stream_id, u8 urgency);

/** A server-sent stream's send class and its place inside a flow, set by
 * wired_server_wt_stream_schedule (the MoQT hub's draft-ietf-moq-transport
 * -22 7.2 order on top of the RFC 9218 urgency). */
typedef struct {
  /** RFC 9218 2.1 urgency, 0..7, lower first. */
  u8 urgency;
  /** Second class key inside one urgency, lower first (the MoQT hub packs
   * Subscriber Priority << 8 | Publisher Priority). */
  u16 fine;
  /** Streams sharing a nonzero flow and class send in (order, tie) order,
   * lowest first; 0 opts out (every stream of the class sends). */
  u64 flow;
  /** Rank inside the flow, compared before tie. */
  u64 order;
  /** Rank between equal orders inside the flow. */
  u64 tie;
} wired_wt_sched;

/** Set a server-sent stream's full send class (see wired_wt_sched).
 * Each pump pass sends from the best (urgency, fine) class among streams
 * that can send right now, one slice per stream, the longest-waiting one
 * first; inside a nonzero flow only the streams with the lowest (order,
 * tie) among that flow's ready streams of the class take part. A stream
 * that cannot send never holds back another. While better streams never
 * stop, one slice in 16 (of any size) goes to the ready stream of any class
 * that waited longest (RFC 9218 10.1), but only while the connection's
 * credit has room for 16: with a peer that keeps it below that, the worse
 * classes can still wait for ever. Long-lived streams do not go before
 * one-shot ones of their class, so give voice a better class than bulk. The
 * setting lasts until the send slot is released.
 * @param s the session whose connection carries the stream
 * @param stream_id a stream holding an open send slot
 * @param k the class; k->urgency must be 0..7
 * @return 1 applied, negative when k->urgency is above 7, s resolves to no
 *   live connection, or stream_id names no open send slot */
int wired_server_wt_stream_schedule(
    wired_wt_session* s, u64 stream_id, const wired_wt_sched* k);

/** The connection's current delivery-rate estimate for s, in kbps:
 * BBR's bottleneck bandwidth once it has a sample, else cwnd / smoothed
 * RTT. It tracks what the congestion controller allows, so a sender that
 * stays below its window (app-limited) may see it grow slowly.
 * @param s the session whose connection is asked
 * @return kbps, or 0 when unknown (no RTT sample yet, or s resolves to no
 *   live connection) */
u64 wired_server_wt_est_kbps(wired_wt_session* s);

/** draft-ietf-webtrans-http3-16 4.8: a keying material exporter for session
 * s -- the TLS exporter of RFC 9846 7.5 over the connection's
 * exporter_secret, with the label "EXPORTER-WebTransport" and the
 * serialized WebTransport Exporter Context (s's session ID, then label and
 * context, each with an 8-bit length) as its context. Sessions sharing a
 * connection get independent keying material.
 * @param s the session the exporter is derived for
 * @param label the application's exporter label (at most 255 bytes)
 * @param context the application's exporter context (at most 255 bytes;
 *   empty when the application supplies none)
 * @param out receives exactly out.n bytes of keying material
 * @return 1 on success, 0 when s resolves to no live connection, the
 *   handshake has not derived the exporter secret yet, or a length does
 *   not fit */
int wired_server_wt_exporter(
    wired_wt_session* s, wired_span label, wired_span context, wired_mspan out);

/** Ends a stream opened for appending with NO further bytes: a bare FIN on
 * an otherwise-empty final round (RFC 9000 19.8 permits a zero-length
 * STREAM frame carrying only FIN). Use this instead of
 * wired_server_wt_stream_send when the app has determined the stream is
 * over but has no new bytes to send with it -- e.g. the peer's own source
 * stream closed with no trailing data of its own on that side (a
 * WebTransport writer's close() can arrive as its own byte-less frame,
 * separate from the data written just before it). The FIN does not wait for
 * earlier rounds to be acknowledged: it rides their last unsent bytes, or
 * follows at once when all were sent. The send slot frees itself once data
 * and FIN are acknowledged, same as wired_server_wt_stream_send's fin=1
 * round.
 * @param s the session whose connection carries the stream
 * @param stream_id a stream opened by one of the three open_*_stream calls,
 *   or already appended to via wired_server_wt_stream_send(fin=0)
 * @return 1 accepted, negative when s resolves to no live connection or
 *   stream_id names no open send slot */
int wired_server_wt_stream_fin(wired_wt_session* s, u64 stream_id);

/** Hold or release the receive flow-control credit of a client-initiated
 * stream (RFC 9000 4.1/19.10): while held, the loop stops RAISING the
 * advertised MAX_STREAM_DATA for stream_id as the app consumes its bytes,
 * so the peer's remaining send window drains and it pauses -- backpressure
 * without discarding anything. The advertisement is never lowered (an
 * advertisement MUST NOT decrease), so bytes the peer was already granted
 * still arrive and must be absorbed by the app; hold=0 resumes raising on
 * one of the loop's next steps. A hold placed on a bidi stream before its
 * first grant still lets that one grant through (it lifts the stream from
 * the request-stream initial credit to the WebTransport buffer). Applies
 * to the receive slot (bidi or uni)
 * currently reassembling stream_id on s's connection. Like the other
 * wired_server_wt_* calls, call this from within the loop's callbacks.
 * @param s the session whose connection carries the stream
 * @param stream_id the client-initiated stream whose credit to hold
 * @param hold 1 to freeze the advertised credit, 0 to resume raising
 * @return 1 applied, negative when s resolves to no live connection or
 *   stream_id names no receive slot on it */
int wired_server_wt_stream_hold(wired_wt_session* s, u64 stream_id, int hold);

/** Abort a stream opened for appending: queue a standard RESET_STREAM (RFC
 * 9000 19.4) on stream_id carrying error_code mapped into HTTP/3's
 * WebTransport range (draft-ietf-webtrans-http3-15 SS4.4/8.2) and the
 * stream's bytes-sent-so-far as its Final Size, delivered on one of the
 * loop's next steps. Resets queue into a small bounded latch (several
 * streams can be aborted between steps -- e.g. a relay fanning one source
 * out to many subscribers); a FULL latch refuses the call and leaves the
 * stream untouched, so a caller can retry once a later step drains it. On
 * success the stream's send slot is freed at once, releasing the app's
 * payload view and dropping any not-yet-sent bytes (RFC 9000 19.4:
 * delivery is abandoned). A peer that negotiated reset_stream_at gets
 * RESET_STREAM_AT covering the WebTransport header instead
 * (draft-ietf-webtrans-http3-17 4.4); if the header has not all been sent
 * yet, the SDK keeps a copy of it, sends it, and only then the reset. The
 * stream counts as ended for the app right away (writes fail, not in
 * flight, the view is free), but it keeps its send slot until the header
 * is out: a peer that withholds the stream's flow-control credit keeps the
 * slot taken, and enough such resets fill the connection's send slots, so
 * later opens fail until the peer grants credit or the connection ends.
 * Such a deferred reset needs no latch entry, so a full latch does not
 * refuse it. No STOP_SENDING accompanies the reset: the
 * streams this API opens are server-initiated uni streams, which have no
 * peer-to-server half to stop (RFC 9000 19.5).
 * @param s the session whose connection carries the stream
 * @param stream_id the stream to abort
 * @param error_code the WebTransport application error code to report
 * @return 1 queued (or nothing to do: the stream's send part already ended,
 *   its FIN ACKed or an earlier reset sent -- no RESET_STREAM goes out),
 *   0 when s resolves to no live connection or the reset latch is full
 *   (nothing changed; retry on a later step) */
int wired_server_wt_stream_reset(
    wired_wt_session* s, u64 stream_id, u32 error_code);

/** Asks the peer to stop sending on a PEER-initiated stream: queues one
 * STOP_SENDING (RFC 9000 19.5) carrying error_code mapped into HTTP/3's
 * WebTransport range, kept for resending until ACKed like a reset
 * (RFC 9000 13.3). The receive-side counterpart of
 * wired_server_wt_stream_reset: a client uni stream has no server send
 * part to reset, and a RESET_STREAM arriving for what the client sees
 * as its send-only stream is connection-fatal at the client
 * (RFC 9000 19.4).
 * @param s the session whose connection carries the stream
 * @param stream_id the peer-initiated stream to stop
 * @param error_code the WebTransport application error code to report
 * @return 1 queued, 0 when s resolves to no live connection or the
 *   latch is full (nothing changed; retry on a later step) */
int wired_server_wt_stream_stop(
    wired_wt_session* s, u64 stream_id, u32 error_code);

/** 1 while a send slot on s's connection still holds stream_id -- its
 * bytes not yet fully acknowledged, or the stream still open for
 * appends -- and 0 once the slot was reaped or stream_id never named a
 * server-sent stream on this session. A payload handed to
 * wired_server_wt_open_uni above the slot's staging capacity is held as a
 * VIEW (see its doc); this is the signal that the view may be reused.
 * @param s the session whose connection carries the stream
 * @param stream_id a stream id returned by one of the open_* calls
 * @return 1 in flight, 0 otherwise */
int wired_server_wt_stream_inflight(wired_wt_session* s, u64 stream_id);

/** Bytes accepted on stream_id that never went out once. Bytes sent and
 * waiting for an ACK, or lost and waiting for a resend, do not count. A
 * link (or peer window) slower than the app's rounds leaves some, and so
 * does a congestion window still growing over a long RTT, for a few round
 * trips. On a QMux session the connection's ring is shared and
 * written in order, so everything in it the socket has not taken counts
 * too, whichever stream it belongs to.
 * @param s the session whose connection carries the stream
 * @param stream_id a stream holding an open send slot
 * @return the byte count, 0 when no send slot holds stream_id */
u64 wired_server_wt_stream_unsent(wired_wt_session* s, u64 stream_id);

/** The minimum RTT of s's connection (RFC 9002 5.2), in ms: the path's own
 * delay, without the queue a slow link builds up. After persistent
 * congestion it restarts from the newest sample and may hold some queue for
 * a while.
 * @param s the session whose connection is asked
 * @return ms, or 0 when unknown (no RTT sample yet, a QMux session, or s
 *   resolves to no live connection) */
u64 wired_server_wt_min_rtt_ms(wired_wt_session* s);

/** Bytes s's connection has sent, all streams together: two calls that
 * differ mean the peer acknowledged something in between, not necessarily
 * these bytes. On QUIC these are the stream
 * bytes sent for the first time (RFC 9000 4.1) by the time the newest ACK
 * advanced the largest acknowledged packet number: a resend, a DATAGRAM or
 * an ACK does not count, and the number stands still for a peer that
 * acknowledges nothing, however open its windows are, or that opens no flow
 * control window. On a QMux session they are all bytes the socket took,
 * DATAGRAMs, QX_PING and other control frames included, and the socket
 * takes some for a peer that is gone until its send buffer is full.
 * @param s the session whose connection is asked
 * @return the byte count, 0 when s resolves to no live connection */
u64 wired_server_wt_bytes_sent(wired_wt_session* s);

/** Queue one HTTP Datagram (RFC 9297) to this session's peer: the SDK
 * prefixes the quarter-stream-id varint (the session's CONNECT stream id /
 * 4, RFC 9297 2.1) and sends it as a QUIC DATAGRAM (RFC 9221) on one of the
 * loop's next steps. The payload is copied at queue time, so it need not
 * outlive the call. Unlike wired_server_broadcast_datagram's single
 * last-writer-wins slot, sends queue into a bounded ring, so a burst of
 * many datagrams is delivered without overwriting. Frames exceeding the
 * peer's advertised max_datagram_frame_size are dropped at send time (RFC
 * 9221 3), matching this SDK's existing per-connection DATAGRAM policy.
 * A full ring makes room by dropping the oldest queued datagram of a
 * connection holding more of it than s's (counted in
 * wired_srvrun_wt_usage.datagrams_evicted), so one connection whose window
 * never reopens cannot starve the rest.
 * @param s the session the datagram is addressed to
 * @param payload the HTTP Datagram payload (qsid prefix NOT included)
 * @return 1 queued, 0 when s resolves to no live connection, this
 *   endpoint's SETTINGS have not been sent yet (RFC 9297 2.1), the ring is
 *   full and no connection holds more of it than this one, or the prefixed
 *   payload exceeds a ring slot */
int wired_server_wt_send_datagram_to(wired_wt_session* s, wired_span payload);

/** wired_server_wt_send_datagram_to with a priority (RFC 9221 5.1): the
 * ring sends its most urgent datagram first, in call order within one
 * urgency. wired_server_wt_send_datagram_to uses urgency 3.
 * @param s the session the datagram is addressed to
 * @param payload the HTTP Datagram payload (qsid prefix NOT included)
 * @param urgency 0 (most urgent) to 7, the RFC 9218 urgency scale
 * @return 1 queued, 0 on any wired_server_wt_send_datagram_to failure or
 *   when urgency is above 7 */
int wired_server_wt_send_datagram_prio(
    wired_wt_session* s, wired_span payload, u8 urgency);

/** draft-ietf-webtrans-http3-15 SS4.2/SS4.4/8.2 (WTH3-067): close s's
 * WebTransport session: send a WT_CLOSE_SESSION capsule (app_error_code,
 * message) followed immediately by FIN on the session's own CONNECT stream,
 * then reset every other WT stream the session owns with WT_SESSION_GONE and
 * transition the session to closed. Queued (not sent inline) for delivery on
 * one of the loop's next steps, the same deferred shape as wired_server_wt_
 * send_datagram_to; a second call before the first drains overwrites the
 * pending one (last-writer-wins, same policy as this SDK's other single-slot
 * WT queues). Callable only from inside the server's own loop (a callback).
 * On a raw-QUIC session (wired_server_session_is_raw) the close is instead
 * the connection's application CONNECTION_CLOSE (0x1d, RFC 9000 19.19)
 * carrying app_error_code verbatim and at most 48 bytes of message
 * (draft-ietf-moq-transport-19 3.5, -22 6.6).
 * @param s the session to close
 * @param app_error_code the WebTransport application error code to report
 * @param message UTF-8 reason, message.n <= WTCAPSULE_CLOSE_MESSAGE_MAX
 *   (copied at call time, so it need not outlive the call); a longer message
 *   is truncated to the cap
 * @return 1 queued, 0 when s resolves to no live connection */
int wired_server_wt_close_session(
    wired_wt_session* s, u32 app_error_code, wired_span message);

/** draft-ietf-webtrans-http3-15 4.7: ask the peer to wind s down by sending
 * a WT_DRAIN_SESSION capsule on s's CONNECT stream. Queued for one of the
 * loop's next steps, and sent at most once per session: a repeat call (or
 * the drain the server's own GOAWAY already sent) succeeds without sending
 * again. The session stays open. Callable only from inside the server's
 * own loop (a callback).
 * @param s the session to drain
 * @return 1 queued (or already drained), 0 when s resolves to no live
 *   connection (e.g. the session already closed) or is a raw-QUIC session,
 *   which has no transport-level drain (draft-ietf-moq-transport-19 3.6) */
int wired_server_wt_drain_session(wired_wt_session* s);

/** 1 when s is the implicit session of a raw-QUIC application connection
 * (wired_rawq_on_session), 0 for a WebTransport session or when s resolves
 * to no live connection. On a raw session the wired_server_wt_* send API
 * applies the native-QUIC binding: no stream signal or datagram
 * quarter-stream-id, reset codes sent verbatim, and close as a
 * CONNECTION_CLOSE 0x1d carrying the code (draft-ietf-moq-transport-19
 * 3.5, -22 6.6; RFC 9000 19.19). Callable only from inside the server's
 * own loop (a callback).
 * @param s the session to ask about
 * @return 1 raw QUIC, 0 otherwise */
int wired_server_session_is_raw(wired_wt_session* s);

/** Current WebTransport occupancy of the server loop the caller runs in,
 * against the compile-time capacities -- for an app exposing stats. A
 * point-in-time snapshot, unlike wired_srvrun_env_wt_usage's cumulative
 * totals. */
typedef struct {
  /** WT sessions open now on main-port connections (all of them without
   * wired_srvrun_opt.aux_port; the aux listener's are not counted) */
  usz sessions;
  /** most sessions the main port holds at once: its share of the slots */
  usz sessions_cap;
  usz peer_streams;     /**< client-opened WT bidi/uni streams open now */
  usz peer_streams_cap; /**< most such streams the server holds at once */
} wired_wt_occupancy;

/** Snapshot the calling loop's WebTransport occupancy into *out.
 * Callable only from inside the server's own loop (a callback).
 * @param out receives the counts
 * @return 1 */
int wired_server_wt_occupancy(wired_wt_occupancy* out);

/** Register the calling thread as srvthreads worker `index` of `n_total`,
 * with its own N-ring inbox row (inbox_row[j] receives broadcasts sent by
 * worker j, j != index only -- the caller's own broadcasts reach its own
 * connections directly, not through this row, so double-delivery to itself
 * never happens) and its own env (the connection table
 * wired_server_broadcast_datagram fans out into when this thread is the
 * caller). Called once by each worker before serving, typically right before
 * wired_srvrun_serve_env. n_total, inbox_row and env are owned by the caller
 * (srvthreads); srvrun only keeps pointers into them and never allocates or
 * frees them itself, so all three must stay live and unmoved until
 * wired_srvrun_broadcast_unregister.
 * @param index this worker's 0-based index, < n_total
 * @param n_total total worker count in the mesh, <= 16 (srvrun's fixed
 *   registry capacity)
 * @param inbox_row this worker's own row of n_total rings, row[j] fed by
 *   worker j's broadcasts (j != index; row[index] is never written)
 * @param env this worker's own wired_srvrun_env, the connection table a
 *   broadcast this thread sends is fanned out into directly */
void wired_srvrun_broadcast_register(
    int                  index,
    int                  n_total,
    wired_srvinbox_ring* inbox_row,
    wired_srvrun_env*    env);

/** Unregister the calling thread's broadcast registry entry (symmetric with
 * wired_srvrun_broadcast_register), typically at worker shutdown. A no-op if
 * the calling thread was never registered. */
void wired_srvrun_broadcast_unregister(void);

#endif
