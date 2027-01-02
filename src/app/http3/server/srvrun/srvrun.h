#ifndef WIRED_SRVRUN_SRVRUN_H
#define WIRED_SRVRUN_SRVRUN_H

#include "app/http1/h1/h1post.h"
#include "app/http3/server/srvboot/srvboot.h"
#include "app/http3/server/srvinbox/srvinbox.h"
#include "app/http3/server/srvloop/srvloop.h"
#include "app/http3/server/srvrun/srvrun_opt.h"
#include "app/http3/server/srvxdp/srvxdp.h"
#include "app/qpack/qpack/field.h"
#include "app/webtransport/capsule/wtcapsule/wtcapsule.h"
#include "app/webtransport/session/session/session.h"

/** @file
 * The complete server event loop: the sanctioned socket-owning layer over the
 * socket-free srvboot/srvloop core. */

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
 * received from. Nothing is paced or resent. Consecutive datagrams of one size
 * for one peer are copied and leave together, at the latest when the loop has
 * served what it received, or ends its turn; outside of a turn each is sent
 * before this returns. The Don't Fragment bit is set unless
 * wired_srvrun_opt.no_df is: one larger than the path's MTU is dropped, and
 * those that leave with it still go.
 * @param to the destination, usually a copy of the address on_udp got
 * @param dscp its Differentiated Services Code Point (RFC 2474 3), 0 to 63;
 *   0 is best effort. QUIC's packets keep theirs. The AF_XDP driver sends
 *   everything as best effort.
 * @param dg the datagram
 * @return 1 when it was taken, or handed to the kernel or the driver; 0 when
 *   that failed (it is dropped), when dg is empty, or when the calling
 *   thread's run is not serving */
int wired_server_udp_send(const sockaddr* to, u8 dscp, wired_span dg);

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
