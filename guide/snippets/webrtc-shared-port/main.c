#define WIRED_MAIN
#include "wired.h"

/* QUIC packets have the bit 0x40 set in their first byte. wired hands every
 * datagram without it to on_udp, before any QUIC processing. */
static const char* class_of(u8 first) {
  if (first <= 3) {
    return "STUN";
  }
  if (first >= 20 && first <= 63) {
    return "DTLS";
  }
  return first >= 128 ? "RTP" : 0; /* 128-191; 4-19 belong to nobody */
}

static void on_udp(
    void* ctx, u64 now_ms, const sockaddr* from, wired_mspan dg) {
  (void)ctx;
  (void)now_ms;
  const char* name = class_of(dg.p[0]);
  if (!name) {
    wired_log_str("dropped one of no class\n");
    return;
  }
  wired_dprintf(2, "%s-class datagram, %llu bytes\n", name, (u64)dg.n);
  /* Anyone can write any source address: never answer with more than came
   * in until your protocol has proved who is there. */
  wired_server_udp_send(from, 0, wired_span_of(dg.p, dg.n));
}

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
  *content_type = "text/plain";
  wired_obuf_printf(body_out, "HTTP/3 on the same port");
  return 1;
}

int wired_main(int argc, char** argv) {
  /* The same fixed demo identity as the HTTP/3 hello page. */
  static wired_srvboot_demo_keys keys;
  wired_srvboot_id               id;
  wired_srvboot_demo(&id, &keys, 0x50, "guide-h3");

  wired_srvrun_opt opt = {0};
  opt.incoming_cpu     = -1;
  opt.on_udp           = on_udp;

  u16 port                 = (u16)wired_cliargs_int(argc, argv, "--port", 4433);
  wired_srvrun_handler h   = {.cb = on_request};
  wired_srvrun_obs     obs = {0};
  return wired_server_run_opt(port, &id, h, obs, &opt) ? 0 : 1;
}
