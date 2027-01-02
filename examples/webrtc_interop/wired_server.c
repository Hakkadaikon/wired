/* The server the browsers are tested against (docs/verification/interop.md
 * 7.1): one WebRTC peer layer (app/webrtc/peer/wired_rtc.h) on the UDP port
 * of a wired server, sending back what it receives. libc-free, x86_64-linux.
 *
 * Signalling is POST /rtc (rtciop_post.c), over HTTPS on the TCP port of the
 * same number or over HTTP/3. The driver flags of the SDK apply, so the same
 * binary runs over a UDP socket or, without the TCP port, over AF_XDP
 * (--ifindex N --skb-mode).
 *
 *   --port N          UDP and TCP port (default 4433)
 *   --webrtc-ip A     IPv4 address the answers name
 *   --webrtc-ip6 A    IPv6 address the answers name; one of the two is needed
 *   --webrtc-loopback those may be loopback addresses
 *
 * For tests only: whoever reaches the port gets a peer. */

#define WIRED_MAIN /* this TU emits the libc memcpy/memset shim */
#include "common/bytes/iptext/iptext.h"
#include "common/bytes/util/be.h"
#include "common/platform/clock/mono.h"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.h"
#include "crypto/pki/cert/p256cert/p256cert.h"
#include "webrtc_interop/rtciop.h"

static wired_rtc_slot g_slots[RTCIOP_PEERS];
static u8             g_priv[32], g_cert[P256CERT_DER_MAX];

static void on_udp(
    void* ctx, u64 now_ms, const sockaddr* from, wired_mspan dg) {
  rtcaddr a =
      wired_rtc_addr_in(from->addr, be_get_be16((const u8*)&from->port_be));
  (void)ctx;
  rtciop_n.dg_in++;
  wired_rtc_on_udp(&rtciop_rtc, now_ms, &a, dg);
}

static void rtc_send(void* ctx, const rtcaddr* to, u8 dscp, wired_span dg) {
  sockaddr sa = {
      .family = WIRED_AF_INET6, .port_be = be_get_be16((const u8*)&to->port)};
  (void)ctx;
  rtciop_n.dg_out++;
  wired_rtc_addr_out(to, sa.addr);
  (void)wired_server_udp_send(&sa, dscp, dg);
}

static void on_step(void* ctx, u64 now_ms) {
  (void)ctx;
  wired_rtc_tick(&rtciop_rtc, now_ms);
}

/* A fresh key and certificate for each run: the answer names its hash. */
static int rtc_cert(wired_rtc_cfg* c) {
  u8           pub[P256_PUBKEY_LEN]; /* 04 x y */
  p256cert_key k  = {g_priv, pub + 1, pub + 33, 0, wired_clock_epoch_secs()};
  wired_obuf   o  = obuf_of(g_cert, sizeof g_cert);
  int          ok = p256_keygen(g_priv) && p256_pubkey_encode(pub, g_priv) &&
                    p256cert_build(&k, &o);
  c->priv         = g_priv;
  c->cert         = wired_span_of(g_cert, o.len);
  return ok;
}

static void rtc_addr4(const char* s, wired_rtc_cfg* c, u16 port) {
  rtcaddr a = {.port = port};
  if (!s) {
    return;
  }
  if (!iptext_v4_parse(wired_span_cstr(s), a.addr)) {
    wired_die("--webrtc-ip: expected a.b.c.d\n");
  }
  c->addr[c->addr_n++] = a;
}

static void rtc_addr6(const char* s, wired_rtc_cfg* c, u16 port) {
  rtcaddr a = {.port = port, .v6 = 1};
  if (!s) {
    return;
  }
  if (!iptext_v6_parse(wired_span_cstr(s), a.addr)) {
    wired_die("--webrtc-ip6: expected an IPv6 address\n");
  }
  c->addr[c->addr_n++] = a;
}

static void rtc_start(int argc, char** argv, const wired_srvdriver_opt* opt) {
  wired_rtc_cfg c = {
      .send     = rtc_send,
      .cb       = rtciop_echo(),
      .loopback = (u8)wired_cliargs_flag(argc, argv, "--webrtc-loopback"),
      .no_df    = (u8)opt->run.no_df,
      .epoch_ms = wired_clock_epoch_secs() * 1000 - clock_mono_ms()};
  rtc_addr4(wired_cliargs_str(argc, argv, "--webrtc-ip", 0), &c, opt->port);
  rtc_addr6(wired_cliargs_str(argc, argv, "--webrtc-ip6", 0), &c, opt->port);
  if (!rtc_cert(&c) ||
      !wired_rtc_init(&rtciop_rtc, &c, g_slots, RTCIOP_PEERS)) {
    wired_die("no usable --webrtc-ip/--webrtc-ip6, or no certificate\n");
  }
}

/* The same commands over HTTP/3: the way in when the run has no TCP side. */
static int on_request(
    void*                       ctx,
    const wired_h3reqdrive_req* req,
    u64                         offset,
    wired_obuf*                 body_out,
    const char**                content_type,
    int*                        more,
    u64*                        total_size) {
  wired_post_req rq = {
      .target = wired_span_of(req->path, req->path_len),
      .body   = wired_span_of(req->body, req->body_len)};
  (void)offset; /* an answer fits the first round */
  (void)more;
  (void)total_size;
  body_out->len = 0;
  return rtciop_post(ctx, &rq, body_out, content_type) == 200;
}

/* The AF_XDP driver serves UDP only. */
static void run_tcp(wired_srvdriver_opt* opt) {
  if (opt->kind != WIRED_SRVDRIVER_XDP) {
    opt->run.qmux_port      = opt->port;
    opt->run.qmux_post_path = "/rtc";
    opt->run.on_post        = rtciop_post;
  }
}

static void run_setup(wired_srvdriver_opt* opt) {
  opt->run.incoming_cpu = -1;
  opt->run.on_udp       = on_udp;
  opt->run.on_step      = on_step;
  run_tcp(opt);
}

__attribute__((used)) int wired_main(int argc, char** argv) {
  static wired_srvboot_demo_keys keys;
  wired_srvboot_id               id = {0};
  wired_srvdriver_opt            opt;
  wired_srvrun_handler           h   = {.cb = on_request};
  wired_srvrun_obs               obs = {0};
  wired_srvboot_demo(&id, &keys, 0x60, "RTCIOP");
  id.now_secs = wired_clock_epoch_secs();
  if (!wired_srvdriver_parse(argc, argv, &opt)) {
    wired_die("bad driver flags\n");
  }
  rtc_start(argc, argv, &opt);
  run_setup(&opt);
  if (!wired_srvdriver_run(&id, h, obs, &opt)) {
    wired_die("listen failed\n");
  }
  return 0;
}
