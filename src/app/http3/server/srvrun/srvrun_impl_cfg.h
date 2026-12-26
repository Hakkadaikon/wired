#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_CFG_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_CFG_H

/* Internal to srvrun: the run context (srvrun_cfg), split out of
 * srvrun_impl_srvrun.h for the Halstead file cap. */

#include "app/http3/server/srvrun/srvrun.h"
#include "common/profile/path_slots.h"

/* Multipath (RFC 10069) is not finished: only a test build
 * (`TEST_MAX_PATHS=1 just ninja ...`) serves it, to every client that offers
 * it, with this many paths. */
#ifndef WIRED_TEST_MAX_PATHS
#define WIRED_TEST_MAX_PATHS 0
#endif

/* The largest wired_srvboot_id.max_paths a run accepts. */
#define SRVRUN_PATHS_READY WIRED_TEST_MAX_PATHS

/* The server's fixed run context: the bound socket and the application's
 * identity + request handler. `id` points at the caller's identity struct
 * (examples/word_list's wired_main owns it) and is NOT const: a SIGHUP
 * reload (RFC 9114 5.2 note; see srvrun_reload_if_requested) overwrites
 * id->chain/chain_count/cert_seed in place so every later cold-started
 * connection (wired_srvboot_accept, via srvrun_slot_id) picks up the new
 * material. Live connections never re-read id after their handshake keys are
 * derived, so a reload never disturbs them (RFC 9001 4). cert_path/key_path
 * are 0 unless --cert/--key were given, disabling reload entirely. Passed by
 * pointer so no per-datagram copy (a Parameter Object folds what were 4
 * separate args threaded through every step).
 * views: qlog_path=own, keylog_path=own, cert_path=own, key_path=own,
 * wt_protocols=own */
typedef struct {
  i64                   fd;
  wired_srvboot_id*     id;
  wired_srvloop_handler handler;
  void*                 ctx;
  const char*           qlog_path;   /**< qlog file path, or 0 to disable */
  const char*           keylog_path; /**< NSS key log path, or 0 to disable */
  const char*           cert_path; /**< cert.pem path, or 0 to disable reload */
  const char*           key_path;  /**< key.pem path, or 0 to disable reload */
  int                   cc_algo;   /**< CC_ALGO_* for fresh connections */
  int                   busy_poll; /**< 1: nonblocking spin instead of poll */
  wired_wt_on_datagram  wt_on_datagram;    /**< app WT datagram callback, 0 to
                                            * disable */
  void*                   wt_datagram_ctx; /**< opaque ctx for wt_on_datagram */
  wired_wt_on_stream_data wt_on_stream_data; /**< app WT stream-data callback,
                                              * 0 to disable */
  void*         wt_stream_data_ctx; /**< opaque ctx for wt_on_stream_data */
  wired_srvxdp* xdp; /**< 0 = UDP socket path; non-0 = AF_XDP driver */
  /** The mutable server state this run drives -- g_srvrun_env for
   * wired_server_run/wired_server_run_opt, or a caller-supplied instance for
   * wired_srvrun_serve_env. Never 0 once srvrun_loop is reached. */
  wired_srvrun_env* env;
  /** 1 when this instance does not own SIGTERM/SIGHUP (a srvthreads worker:
   * the control thread installs the handlers and owns the shutdown word,
   * this instance only polls it). Such an instance keeps SIGTERM/SIGHUP
   * blocked for its whole lifetime (srvthreads blocks before cloning), so an
   * unbounded blocking wait -- plain recvmmsg with nothing in flight -- would
   * never be interrupted and would never observe shutdown. Forces the same
   * timeout-bounded wait busy_poll/xdp already use, so the loop head's
   * shutdown poll (srvrun_step) is reached at least once per SRVRUN_PTO_MS
   * even when idle. */
  int no_signal_handlers;
  /** AF_XDP core-routing: -1 disabled, >= 0 (only meaningful when xdp is
   * also set) is this worker's own core/queue index, see
   * wired_srvrun_opt.core_id. */
  int core_id;
  /** WebTransport subprotocol negotiation (draft-ietf-webtrans-http3-15
   * SS3.4): space-separated server subprotocol list, 0 to disable. */
  const char* wt_protocols;
  /** Session-established notification, 0 to disable. */
  wired_wt_on_session wt_on_session;
  void*               wt_session_ctx; /**< opaque ctx for wt_on_session */
  /** RFC 9000 8.1.2 forced address validation, see wired_srvrun_opt. */
  int force_retry;
  /** WT resource lookup, 0 to disable, see wired_srvrun_opt. */
  wired_wt_resource_check wt_resource_check;
  void*                   wt_resource_ctx; /**< opaque ctx for
                                            * wt_resource_check */
  /** WT stream-reset delivery, 0 to disable, see wired_srvrun_opt. */
  wired_wt_on_stream_reset wt_on_stream_reset;
  void* wt_stream_reset_ctx; /**< opaque ctx for wt_on_stream_reset */
  /** WT session-ended delivery, 0 to disable, see wired_srvrun_opt. */
  wired_wt_on_session_close wt_on_session_close;
  void* wt_session_close_ctx; /**< opaque ctx for wt_on_session_close */
  /** Per-step app hook, 0 to disable, see wired_srvrun_opt. */
  wired_srvrun_on_step on_step;
  void*                on_step_ctx; /**< opaque ctx for on_step */
  /** status/header-aware app responder, used instead of handler when set
   * (wired_srvrun_handler.http) */
  wired_http_handler http;
  /** request-body streaming callback (wired_srvrun_handler.on_body) */
  wired_srvloop_on_body on_body;
  /** WT Origin verdict, 0 to disable, see wired_srvrun_opt. */
  int (*wt_origin_check)(void* ctx, wired_span origin, wired_span authority);
  void* wt_origin_ctx; /**< opaque ctx for wt_origin_check */
} srvrun_cfg;

#endif
