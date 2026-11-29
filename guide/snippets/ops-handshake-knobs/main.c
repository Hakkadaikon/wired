#define WIRED_MAIN
#include "wired.h"

static int on_request(
    void*                       ctx,
    const wired_h3reqdrive_req* req,
    u64                         offset,
    wired_obuf*                 body_out,
    const char**                content_type,
    int*                        more,
    u64*                        total_size) {
  (void)ctx;
  (void)req;
  (void)offset;
  (void)more;
  (void)total_size;
  wired_log_str("request /\n");
  *content_type = "text/plain";
  wired_obuf_printf(body_out, "ok");
  return 1;
}

int wired_main(int argc, char** argv) {
  /* The same fixed demo identity as the HTTP/3 hello page. */
  static wired_srvboot_demo_keys keys;
  wired_srvboot_id               id;
  wired_srvboot_demo(&id, &keys, 0x50, "guide-h3");
  /* Non-0 enables session-ticket resumption (RFC 8446 4.6.1): the seed the
   * rotating ticket keys derive from, here the SDK's per-process draw; a
   * fixed secret of your own keeps tickets valid across restarts. 0-RTT
   * also needs id.early_data = 1. */
  id.ticket_key = wired_srvloop_ticket_key();

  wired_srvrun_opt opt = {0};
  opt.incoming_cpu     = -1;
  /* RFC 9000 8.1.2: answer every Initial with a stateless Retry first,
   * only accepting one that carries a valid Retry token. */
  opt.force_retry = 1;

  wired_srvrun_obs obs = {
      "demo.qlog",   /* RFC 9002-shaped packet_sent/packet_received events */
      "demo.keylog", /* SSLKEYLOGFILE, decrypts a capture in Wireshark */
      0,
      0,
      WIRED_CC_ALGO_CUBIC, /* or WIRED_CC_ALGO_BBR / WIRED_CC_ALGO_NEWRENO;
                            * 0 = the default (Cubic) */
  };

  u16 port               = (u16)wired_cliargs_int(argc, argv, "--port", 4433);
  wired_srvrun_handler h = {.cb = on_request};
  return wired_server_run_opt(port, &id, h, obs, &opt) ? 0 : 1;
}
