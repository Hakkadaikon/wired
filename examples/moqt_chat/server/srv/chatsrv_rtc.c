/* moqt_chat for browsers that speak plain WebRTC (--rtc): the peer layer
 * (app/webrtc/peer/wired_rtc.h) and the bridge (rtc/chatrtc.h) joined to each
 * other, to the hub and gate, and to the run: POST /rtc on the QMux port,
 * datagrams that are not QUIC's on the UDP port, the step. And, alone or
 * with it, answers to STUN Binding requests (--rtc-stun). */

#include "app/webrtc/peer/wired_rtc.h"
#include "app/webrtc/stun/stun_srv.h"
#include "common/bytes/util/be.h"
#include "common/platform/clock/mono.h"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.h"
#include "crypto/pki/cert/p256cert/p256cert.h"
#include "moqt_chat/server/srv/chatsrv_impl.h"

/* Static storage like the one chatsrv: 15 MB of zeroes that no page backs
 * until a browser uses them. */
typedef struct {
  chatsrv*         v;
  int              on;   /* --rtc */
  int              stun; /* --rtc-stun */
  tokbucket        stun_rate;
  u64              stats_next_ms;
  wired_rtc_counts told; /* at the last log line */
  u8               priv[32];
  u8               cert[P256CERT_DER_MAX];
  wired_rtc        rtc;
  chatrtc          bridge;
  wired_rtc_slot   slots[CHATRTC_PEERS];
} chatsrv_rtc;
static chatsrv_rtc chatsrv_rtc_one;

/* --- the run's hooks --- */

/* 1 when dg was a client's question for its address. Answering more than
 * STUN_SRV_PER_S would make a good reflector: the rest is dropped. */
static int chatsrv_rtc_stunned(
    chatsrv_rtc* r, u64 now_ms, const rtcaddr* from, wired_span dg) {
  u8         b[STUN_SRV_MAX];
  wired_obuf o = obuf_of(b, sizeof b);
  if (!stun_srv_reply(from, dg, &o)) {
    return 0;
  }
  if (tokbucket_take(&r->stun_rate, now_ms, STUN_SRV_PER_S, STUN_SRV_PER_S)) {
    chatsrv_rtcport_send(0, from, wired_span_of(o.p, o.len));
  }
  return 1;
}

static int chatsrv_rtc_took(
    chatsrv_rtc* r, u64 now_ms, const rtcaddr* from, wired_span dg) {
  return r->stun && chatsrv_rtc_stunned(r, now_ms, from, dg);
}

static void chatsrv_rtc_on_udp(
    void* ctx, u64 now_ms, const sockaddr* from, wired_mspan dg) {
  chatsrv_rtc* r = ctx;
  rtcaddr      a =
      wired_rtc_addr_in(from->addr, be_get_be16((const u8*)&from->port_be));
  if (!chatsrv_rtc_took(r, now_ms, &a, wired_span_of(dg.p, dg.n)) && r->on) {
    wired_rtc_on_udp(&r->rtc, now_ms, &a, dg);
  }
}

static int chatsrv_rtc_moved(chatsrv_rtc* r) {
  const wired_rtc_counts* now   = &r->rtc.counts;
  int                     moved = !bytes_span_eq(
      wired_span_of((const u8*)now, sizeof *now),
      wired_span_of((const u8*)&r->told, sizeof r->told));
  r->told = *now;
  return moved;
}

/* At most every 10 s, and only when something was counted. */
static void chatsrv_rtc_log(chatsrv_rtc* r, u64 now_ms) {
  char                    line[320]; /* 8 numbers of 20 digits, 110 of text */
  const wired_rtc_counts* n = &r->rtc.counts;
  if (now_ms < r->stats_next_ms) {
    return;
  }
  r->stats_next_ms = now_ms + 10000;
  if (chatsrv_rtc_moved(r)) {
    wired_snprintf(
        line, sizeof line,
        "moqt rtc(10s): refused=%llu stray=%llu stun_muted=%llu "
        "handshakes_bad=%llu timeouts=%llu lapsed=%llu srtp_bad=%llu "
        "unrouted=%llu\n",
        n->refused, n->stray, n->stun_muted, n->handshakes, n->timeouts,
        n->lapsed, n->srtp_bad, n->unrouted);
    wired_log_str(line);
  }
}

/* The hub's step first: the bridge acts on what it was told there. */
static void chatsrv_rtc_on_step(void* ctx, u64 now_ms) {
  chatsrv_rtc* r = ctx;
  chatsrv_on_step(r->v, now_ms);
  wired_rtc_tick(&r->rtc, now_ms);
  chatrtc_step(&r->bridge, now_ms);
  chatsrv_rtc_log(r, now_ms);
}

u16 chatsrv_rtc_post(
    void* ctx, const wired_post_req* rq, wired_obuf* out, const char** ctype) {
  u16 st;
  (void)ctx;
  st = chatrtc_offer(
      &chatsrv_rtc_one.bridge, clock_mono_ms(), rq->target, rq->body, out);
  *ctype = st == 200 ? "application/sdp" : "text/plain";
  return st;
}

/* --- setup --- */

/* A key and certificate of their own: the SDP names the certificate by its
 * hash, so it needs no issuer, and --cert/--key may be replaced while peers
 * hold theirs (SIGHUP). */
static int chatsrv_rtc_cert(chatsrv_rtc* r, wired_rtc_cfg* rc) {
  u8           pub[P256_PUBKEY_LEN]; /* 04 x y */
  p256cert_key k  = {r->priv, pub + 1, pub + 33, 0, wired_clock_epoch_secs()};
  wired_obuf   o  = obuf_of(r->cert, sizeof r->cert);
  int          ok = p256_keygen(r->priv) && p256_pubkey_encode(pub, r->priv) &&
                    p256cert_build(&k, &o);
  rc->priv        = r->priv;
  rc->cert        = wired_span_of(r->cert, o.len);
  return ok;
}

static void chatsrv_rtc_peers(
    chatsrv_rtc* r, const chatcfg* cfg, u64 epoch_ms) {
  wired_rtc_cfg rc = {
      .addr     = {{.port = cfg->opt.port}},
      .addr_n   = 1,
      .loopback = (u8)cfg->rtc_loopback,
      .epoch_ms = epoch_ms,
      .send     = chatsrv_rtcport_send,
      .cb       = {
          .ctx       = &r->bridge,
          .on_up     = chatrtc_on_up,
          .on_gone   = chatrtc_on_gone,
          .on_rtp    = chatrtc_on_rtp,
          .on_frame  = chatrtc_on_frame,
          .on_keyreq = chatrtc_on_keyreq,
          .on_msg    = chatrtc_on_msg}};
  bytes_memcpy(rc.addr[0].addr, cfg->rtc_ip, sizeof cfg->rtc_ip);
  if (!chatsrv_rtc_cert(r, &rc) ||
      !wired_rtc_init(&r->rtc, &rc, r->slots, CHATRTC_PEERS)) {
    wired_die("--rtc: no key, certificate or peer table\n");
  }
}

static void chatsrv_rtc_bridge(chatsrv_rtc* r, chatsrv* v, u64 epoch_ms) {
  chatrtc_cfg cc = {.epoch_ms = epoch_ms};
  chatrtc_init(
      &r->bridge, &cc, chatsrv_rtcport_hub(v), chatsrv_rtcport_media(&r->rtc));
  chatsrv_rtcio_wrap(&v->hub.io, &r->bridge);
}

static void chatsrv_rtc_start(
    chatsrv_rtc* r, chatsrv* v, wired_srvrun_opt* run, const chatcfg* cfg) {
  u64  epoch_ms = wired_clock_epoch_secs() * 1000 - clock_mono_ms();
  char line[80];
  chatsrv_rtc_peers(r, cfg, epoch_ms);
  chatsrv_rtc_bridge(r, v, epoch_ms);
  run->qmux_post_path = CHATSRV_RTC_PATH;
  run->on_post        = chatsrv_rtc_post;
  run->on_step        = chatsrv_rtc_on_step;
  run->on_step_ctx    = r;
  wired_snprintf(
      line, sizeof line,
      "moqt rtc: POST " CHATSRV_RTC_PATH ", udp %u.%u.%u.%u:%u\n",
      cfg->rtc_ip[0], cfg->rtc_ip[1], cfg->rtc_ip[2], cfg->rtc_ip[3],
      (u32)cfg->opt.port);
  wired_log_str(line);
}

void chatsrv_rtc_setup(chatsrv* v, wired_srvrun_opt* run, const chatcfg* cfg) {
  chatsrv_rtc* r = &chatsrv_rtc_one;
  r->v           = v;
  r->stun        = cfg->rtc_stun;
  r->on          = cfg->rtc;
  if (r->on | r->stun) {
    run->on_udp     = chatsrv_rtc_on_udp;
    run->on_udp_ctx = r;
  }
  if (r->on) {
    chatsrv_rtc_start(r, v, run, cfg);
  }
}

int chatsrv_rtc_on(void) { return chatsrv_rtc_one.on; }
