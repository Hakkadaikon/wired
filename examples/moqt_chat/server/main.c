/* Real-UDP MOQT chat server (draft-ietf-moq-transport-23, the draft the
 * frontend offers). libc-free, x86_64-linux, direct syscalls, driven by
 * the single SDK header <wired.h>.
 *
 * The draft is the WebTransport subprotocol (draft-23 6.2.1): the server
 * offers the hub's list (wired_moqt_wt_protocols: moqt-23 moqt-22 moqt-19
 * moqt-18), so a browser that offers "moqt-23" gets a draft-23 session
 * (one uni control stream per side, 6.3); a browser that offers no
 * subprotocol still gets the draft-19 legacy session (one server-opened
 * bidi control stream), with no branch here.
 *
 * Each connected client PUBLISHes exactly one fixed-namespace track (name =
 * participant id) and SUBSCRIBEs to the others; the wired_moqt_ hub
 * (app/moqt/run/moqtrun.h) does the session/subscribe state machines and
 * the relay logic. This file is only the composition root: cli/ parses
 * the flags into one chatcfg, srv/ owns all server state in the one
 * chatsrv below and wires the callbacks to the hub. Single-process driver
 * only -- the hub keeps its peer table in one process's memory (see
 * moqtrun.h's fixed-capacity peer/sub tables), so --workers/--cores
 * multi-process drivers would each run an isolated, non-communicating hub
 * instance. */

#define WIRED_MAIN /* this TU emits the libc memcpy/memset shim */
#include "common/platform/clock/mono.h"
#include "moqt_chat/server/cli/chatcfg.h"
#include "moqt_chat/server/srv/chatsrv.h"

/* The one server context (srv/chatsrv.h): hundreds of KiB plus the 2 MiB
 * cache arena, so static storage, never the stack. */
static chatsrv g_chatsrv;

/* Fixed, deterministic server identity for wired_server_run_opt (same recipe
 * as word_list: a demo needs no key rotation). */
static void server_identity(
    wired_srvboot_id*        id,
    wired_srvboot_demo_keys* k,
    const chatcfg*           cfg,
    u64                      now_secs) {
  wired_srvboot_demo(id, k, 0x50, "MOQCHT");
  id->max_datagram_frame_size = 65535;
  id->now_secs                = now_secs;
  /* --san-ipv4 replaces the demo's 127.0.0.1 SAN; without it a WT CONNECT
   * to 127.0.0.1 stays covered (RFC 9110 7.4, else answered 421). */
  if (cfg->have_san_ipv4) {
    id->san_ipv4 = cfg->san_ipv4;
  }
}

/* Now, rounded down to the start of the UTC day: the cert (and thus the
 * SHA-256 fingerprint the frontend's auto-rejoin pins via
 * serverCertificateHashes) is the only thing that changes across a same-day
 * restart otherwise. p256cert's 1h backdate + 14-day cap (tbs.c) still
 * holds since this only ever moves now_secs earlier within the same day; a
 * restart after UTC midnight still needs a manual rejoin with the new
 * hash. */
static u64 day_start_secs(void) {
  u64 now_secs = wired_clock_epoch_secs();
  return now_secs - now_secs % 86400;
}

/* --cert/--key (or WIRED_CERT/WIRED_KEY, parsed into cfg->obs): a PEM
 * pair replaces the in-memory self-signed identity, and SIGHUP re-reads
 * the same paths (srvrun.h's wired_srvrun_obs) without dropping a
 * connection. */
static void cert_setup(wired_srvboot_id* id, const wired_srvrun_obs* obs) {
  wired_certreload_load_or_selfsigned(
      obs->cert_path, obs->key_path, &g_chatsrv.cert_store, id);
  if (!wired_srvboot_log_fingerprint(2, id)) {
    wired_die("cert build failed\n");
  }
}

__attribute__((used)) int wired_main(int argc, char** argv) {
  wired_srvboot_id        id = {0};
  wired_srvboot_demo_keys keys;
  chatcfg                 cfg;
  wired_srvrun_handler    h = {.http = chatsrv_on_http, .ctx = &g_chatsrv};

  chatcfg_parse(argc, argv, &cfg);
  server_identity(&id, &keys, &cfg, day_start_secs());
  cert_setup(&id, &cfg.obs);
  chatsrv_init(&g_chatsrv, &cfg);
  chatsrv_callbacks(&g_chatsrv, &cfg.opt.run);
  chatsrv_qmux_setup(&g_chatsrv, &cfg.opt.run, &cfg);
  chatsrv_rtc_setup(&g_chatsrv, &cfg.opt.run, &cfg);
  id.raw_alpns = chatsrv_raw_alpns(&g_chatsrv);

  if (!wired_srvdriver_run(&id, h, cfg.obs, &cfg.opt)) {
    wired_die("listen failed\n");
  }
  chatsrv_log_final(&g_chatsrv);
  return 0;
}
