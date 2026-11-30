#define WIRED_MAIN
#include "wired.h"

/* The trust anchors: the store's entries are views into der, so all of it
 * lives as long as the store is used. */
static u8            g_pem[WIRED_HTTPS_TRUST_PEM_MAX];
static u8            g_der[WIRED_HTTPS_TRUST_DER_MAX];
static castore_entry g_roots[WIRED_HTTPS_TRUST_ROOTS];
static castore       g_trust;

/* One request is about 140 KiB: static, and a zeroed request is idle. */
static wired_https_req g_req;
static wired_https_opt g_opt;
static u8              g_body[1024];
static u16             g_pin_port;

/* Fetched one after another. pin: connect to the local fixture (tests and
 * this page only; production leaves pin_port 0). */
static const struct {
  const char* url;
  int         pin;
} g_gets[] = {
    {"http://api.guide.test/", 1},
    {"https://api.guide.test/.well-known/nostr.json?name=alice", 0},
    {"https://api.guide.test/.well-known/nostr.json?name=alice", 1},
    {"https://api.guide.test/missing", 1},
    {"https://www.guide.test/", 1},
};
#define GETS (sizeof g_gets / sizeof g_gets[0])
static usz g_next; /* the g_gets entry running or to start */
static int g_busy;

/* wired_https_err as a log word, by value. */
static const char* const g_errs[] = {
    "none",   "dns",  "connect",   "tls",     "cert",
    "policy", "http", "too-large", "timeout", "status"};

static void start(u64 now_ms) {
  g_opt.pin_port = g_gets[g_next].pin ? g_pin_port : 0;
  /* A refused URL fails here without I/O; the next step reports it. */
  (void)wired_https_get(
      &g_req, &g_opt, wired_span_cstr(g_gets[g_next].url), now_ms);
  g_busy = 1;
}

static void report(int res) {
  /* DONE means any 2xx; a caller that needs exactly 200 checks it. */
  int ok = res == WIRED_HTTPS_DONE && g_req.status == 200;
  wired_dprintf(
      2, "GET %s\n  ok=%d err=%s status=%u body=%.*s\n", g_gets[g_next].url, ok,
      g_errs[g_req.err], (u32)g_req.status,
      WIRED_SPAN_ARG(ok ? g_req.body : wired_span_cstr("")));
  g_busy = 0;
  g_next++;
}

static int all_done(void) { return g_next == GETS; }

/* Called by the event loop every step (at least every 25 ms). */
static void on_step(void* ctx, u64 now_ms) {
  (void)ctx;
  if (all_done()) {
    return;
  }
  if (!g_busy) {
    start(now_ms);
  }
  int res = wired_https_step(&g_req, now_ms);
  if (res != WIRED_HTTPS_PENDING) {
    report(res);
  }
}

int wired_main(int argc, char** argv) {
  usz skipped = 0;
  wired_castore_init(&g_trust, g_roots, WIRED_HTTPS_TRUST_ROOTS);
  usz roots = wired_https_load_trust(
      wired_cliargs_str(argc, argv, "--ca", "ca.pem"),
      wired_mspan_of(g_pem, sizeof g_pem), wired_mspan_of(g_der, sizeof g_der),
      &g_trust, &skipped);
  if (!roots) {
    wired_log_str("no usable root certificate\n");
    return 1;
  }
  wired_dprintf(2, "trust roots=%llu skipped=%llu\n", (u64)roots, (u64)skipped);

  /* The fixture's DNS server; production reads /etc/resolv.conf with
   * wired_dnsstub_resolvconf_first_ns. */
  g_opt.ns = (dnsstub_ns){
      {127, 0, 0, 1},
      WIRED_AF_INET,
      (u16)wired_cliargs_int(argc, argv, "--dns-port", 53)};
  g_opt.pin_ip[0]  = 127;
  g_opt.pin_ip[3]  = 1;
  g_pin_port       = (u16)wired_cliargs_int(argc, argv, "--pin-port", 0);
  g_opt.trust      = &g_trust;
  g_opt.timeout_ms = 4000;
  g_opt.body       = wired_mspan_of(g_body, sizeof g_body);

  static wired_srvboot_demo_keys keys;
  wired_srvboot_id               id;
  wired_srvboot_demo(&id, &keys, 0x50, "guide-h3");
  wired_srvrun_opt opt = {0};
  opt.incoming_cpu     = -1;
  opt.on_step          = on_step;
  u16 port             = (u16)wired_cliargs_int(argc, argv, "--port", 4433);
  int ran              = wired_server_run_opt(
      port, &id, (wired_srvrun_handler){0}, (wired_srvrun_obs){0}, &opt);

  /* Teardown: close the sockets of a request still running. */
  wired_https_abort(&g_req);
  return ran ? 0 : 1;
}
