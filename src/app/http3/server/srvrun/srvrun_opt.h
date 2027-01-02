#ifndef WIRED_SRVRUN_SRVRUN_OPT_H
#define WIRED_SRVRUN_SRVRUN_OPT_H

#include "app/http1/h1/h1post.h"
#include "app/http3/server/srvboot/srvboot.h"
#include "app/http3/server/srvinbox/srvinbox.h"
#include "app/http3/server/srvloop/srvloop.h"
#include "app/http3/server/srvxdp/srvxdp.h"
#include "app/webtransport/capsule/wtcapsule/wtcapsule.h"
#include "app/webtransport/session/session/session.h"

/** @file
 * The options of a server run and the hooks they name; included by
 * srvrun.h. */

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

/** wired_srvrun_opt.path_policy: the path with the lowest RTT whose window has
 * room, so a large transfer spills over to the others. */
#define WIRED_PATH_POLICY_RTT 0
/** wired_srvrun_opt.path_policy: one path at a time, another only when it
 * fails. */
#define WIRED_PATH_POLICY_FAILOVER 1

/** Opt-in polling-driver knobs, both off (0) by default so
 * wired_server_run's behavior is unchanged.
 * views: wt_protocols=caller, qmux_alpns=caller, qmux_ws_path=caller,
 * qmux_post_path=caller, qmux_proxy=caller */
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
  /** The TCP proxies in front of qmux_port, as a comma-separated list of at
   * most 8 addresses or prefixes ("fdaa::/16,10.0.0.1"; IPv4 and IPv6), or 0
   * (the default) for none. When set, a TCP connection is taken only from one
   * of them and only when it begins with a PROXY protocol header (version 1
   * or 2, HAProxy's proxy-protocol.txt) before TLS; the client address in it
   * is what on_post and the HTTP/3 request see. The header is not
   * authenticated, so nothing but the proxy may be able to connect from a
   * listed address. It has at most 536 octets and arrives within
   * qmux_hs_timeout_ms. A malformed list fails the start. */
  const char* qmux_proxy;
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

#endif
