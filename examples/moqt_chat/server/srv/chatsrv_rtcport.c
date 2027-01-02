/* The calls between the bridge (rtc/chatrtc.h), the hub and gate, the peer
 * layer (app/webrtc/peer/wired_rtc.h) and the run's UDP port: each is the
 * other side's function in the shape the caller wants. */

#include "common/bytes/util/be.h"
#include "moqt_chat/server/srv/chatsrv_impl.h"

/* --- bridge -> hub and gate (chatrtc_hub, ctx = the chatsrv) --- */

static void chatsrv_rtcport_open(
    void* ctx, wired_wt_session* s, wired_span path) {
  chatsrv* v = ctx;
  v->sessions_live++;
  wired_moqt_on_session(&v->hub, s, path, wired_span_cstr("moqt-23"));
  chatpend_opened(&v->gate, s, path, 0);
}

static void chatsrv_rtcport_stream(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  wired_moqt_on_stream_data(&((chatsrv*)ctx)->hub, s, sid, d, fin);
}

static void chatsrv_rtcport_dgram(
    void* ctx, wired_wt_session* s, wired_span d) {
  wired_moqt_on_datagram(&((chatsrv*)ctx)->hub, s, d);
}

static void chatsrv_rtcport_reset(void* ctx, wired_wt_session* s, u64 sid) {
  wired_moqt_on_stream_reset(&((chatsrv*)ctx)->hub, s, sid, 1, 0);
}

static void chatsrv_rtcport_aside(void* ctx, wired_wt_session* s) {
  chatroom_aside(&((chatsrv*)ctx)->gate.rooms, s);
}

static void chatsrv_rtcport_settle(void* ctx, int gone) {
  chatroom_settle(&((chatsrv*)ctx)->gate.rooms, gone);
}

/* --- bridge -> browser (chatrtc_media, ctx = the wired_rtc) --- */

static int chatsrv_rtcport_rtp(
    void* ctx, usz peer, usz m, u32 ts, int marker, wired_span payload) {
  return wired_rtc_send_rtp(ctx, peer, m, ts, marker, payload);
}

static void chatsrv_rtcport_skip(void* ctx, usz peer, usz m) {
  wired_rtc_skip_seq(ctx, peer, m);
}

static void chatsrv_rtcport_key(void* ctx, usz peer, usz m) {
  wired_rtc_ask_key(ctx, peer, m);
}

static int chatsrv_rtcport_msg(void* ctx, usz peer, int text, wired_span msg) {
  return wired_rtc_send_msg(ctx, peer, text, msg);
}

static void chatsrv_rtcport_bye(void* ctx, usz peer) {
  wired_rtc_close(ctx, peer);
}

static int chatsrv_rtcport_accept(
    void* ctx, u64 now_ms, wired_span offer, wired_obuf* answer) {
  return wired_rtc_accept(ctx, now_ms, offer, answer);
}

static int chatsrv_rtcport_reoffer(
    void* ctx, u64 now_ms, usz peer, wired_span offer, wired_obuf* answer) {
  return wired_rtc_reoffer(ctx, now_ms, peer, offer, answer);
}

static int chatsrv_rtcport_wants(void* ctx, usz peer, usz m) {
  return wired_rtc_wants_video(ctx, peer, m);
}

static u32 chatsrv_rtcport_kbps(void* ctx, usz peer) {
  return wired_rtc_send_kbps(ctx, peer);
}

static int chatsrv_rtcport_limit(void* ctx, usz peer, usz m, u32 kbps) {
  return wired_rtc_limit(ctx, peer, m, kbps);
}

/* --- peer layer -> UDP port (wired_rtc_cfg.send) --- */

void chatsrv_rtcport_send(
    void* ctx, const rtcaddr* to, u8 dscp, wired_span dg) {
  sockaddr sa = {
      .family = WIRED_AF_INET6, .port_be = be_get_be16((const u8*)&to->port)};
  (void)ctx;
  wired_rtc_addr_out(to, sa.addr);
  (void)wired_server_udp_send(&sa, dscp, dg);
}

chatrtc_hub chatsrv_rtcport_hub(chatsrv* v) {
  return (chatrtc_hub){
      v,
      chatsrv_rtcport_open,
      chatsrv_rtcport_stream,
      chatsrv_rtcport_dgram,
      chatsrv_rtcport_reset,
      chatsrv_on_session_close,
      chatsrv_rtcport_aside,
      chatsrv_rtcport_settle};
}

chatrtc_media chatsrv_rtcport_media(wired_rtc* r) {
  return (chatrtc_media){
      r,
      chatsrv_rtcport_rtp,
      chatsrv_rtcport_skip,
      chatsrv_rtcport_key,
      chatsrv_rtcport_msg,
      chatsrv_rtcport_bye,
      chatsrv_rtcport_accept,
      chatsrv_rtcport_reoffer,
      chatsrv_rtcport_wants,
      chatsrv_rtcport_kbps,
      chatsrv_rtcport_limit};
}
