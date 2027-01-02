#ifndef CHATRTC_FIXTURE_H
#define CHATRTC_FIXTURE_H
/* The WebRTC bridge (examples/moqt_chat/server/rtc/) between a real hub with
 * the real gate and a fake browser side: the example's sources, one bridge,
 * a recorder of what goes to the browsers, and native sessions that send the
 * frontend's own bytes (chatrtc_vectors.h). Included once per TU. */
#include "../chat_fixture.h"
// clang-format off
#include "../../../examples/moqt_chat/server/rtc/chatrtc.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_ctl.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_req.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_rep.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_tgt.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_subrep.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_disc.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_mate.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_io.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_rx.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_rxobj.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_slot.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_rate.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_chunk.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_up.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_vup.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_dn.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_vdn.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_msg.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_offer.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_admit.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_again.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_line.c"
#include "../../../examples/moqt_chat/server/rtc/chatrtc_bw.c"
#include "../../../examples/moqt_chat/server/cli/chatcfg_rtc.c"
#include "../../../examples/moqt_chat/server/srv/chatsrv_rtcio.c"
#include "../../../examples/moqt_chat/server/srv/chatsrv_rtcport.c"
#include "../../../examples/moqt_chat/server/srv/chatsrv_rtcaddr.c"
#include "../../../examples/moqt_chat/server/srv/chatsrv_rtclog.c"
#include "../../../examples/moqt_chat/server/srv/chatsrv_rtc.c"
#include "../../../examples/moqt_chat/server/srv/chatsrv_http.c"
// clang-format on
#include "app/moqt/dgram/moqdg.h"
#include "app/moqt/kvp/moqkvp.h"
#include "chatrtc_vectors.h"

/* UNIX ms of the vectors' Group IDs; the tests' clock starts at 1000. */
#define RTX_EPOCH 1700000000000ULL
#define RTX_START 1000
#define RTX_SPAN(a) wired_span_of((const u8*)(a), sizeof(a))
#define RTX_MSPAN(a) wired_mspan_of(a, sizeof(a))

static chatsrv rtx_v; /* the hub, the gate, the cache */
static chatrtc rtx_c;
static u64     rtx_now;
/* Nothing may call the hub while it runs an io op. */
static int rtx_in_io, rtx_reentered;

/* --- what was sent: to a browser, to a native session, to a stub hub --- */
#define RTX_LOGS 1024
#define RTX_LOG_MAX 1600
typedef struct {
  char op;     /* browser: r k s m c l; native: u(ni) s(tream) d(gram) */
  usz  who, m; /* browser: peer, m-line (m: text); native: session, - */
  u64  sid;
  u32  ts;   /* l: kbit/s */
  int  flag; /* marker, fin */
  usz  n;
  u8   b[RTX_LOG_MAX];
} rtx_ev;
typedef struct {
  rtx_ev e[RTX_LOGS];
  usz    n;
} rtx_log;
static rtx_log rtx_br, rtx_nat, rtx_up;
static int     rtx_taking = 1; /* what the browser's send calls return */

static rtx_ev* rtx_add(rtx_log* l, char op, usz who, wired_span d) {
  rtx_ev* e = &l->e[l->n < RTX_LOGS - 1 ? l->n++ : RTX_LOGS - 1];
  bytes_memset(e, 0, sizeof *e);
  e->op  = op;
  e->who = who;
  e->n   = d.n;
  bytes_memcpy(e->b, d.p, u64_min(d.n, RTX_LOG_MAX));
  return e;
}

/* The i-th event op of who (m-line m, or any with -1) in l, or 0. */
static const rtx_ev* rtx_nth(const rtx_log* l, char op, usz who, int m, usz i) {
  for (usz k = 0; k < l->n; k++) {
    const rtx_ev* e = &l->e[k];
    if (e->op == op && e->who == who && (m < 0 || e->m == (usz)m) && i-- == 0) {
      return e;
    }
  }
  return 0;
}

static usz rtx_count(const rtx_log* l, char op, usz who, int m) {
  usz n = 0;
  while (rtx_nth(l, op, who, m, n)) {
    n++;
  }
  return n;
}

static int rtx_is(const rtx_ev* e, wired_span want) {
  return e && e->n == want.n && want.n <= RTX_LOG_MAX &&
         bytes_span_eq(wired_span_of(e->b, e->n), want);
}

/* --- the fake browser side --- */
static int rtx_rtp(
    void* ctx, usz peer, usz m, u32 ts, int marker, wired_span payload) {
  rtx_ev* e = rtx_add(&rtx_br, 'r', peer, payload);
  (void)ctx;
  e->m    = m;
  e->ts   = ts;
  e->flag = marker;
  return rtx_taking;
}
static void rtx_skip(void* ctx, usz peer, usz m) {
  (void)ctx;
  rtx_add(&rtx_br, 's', peer, wired_span_of(0, 0))->m = m;
}
static void rtx_ask(void* ctx, usz peer, usz m) {
  (void)ctx;
  rtx_add(&rtx_br, 'k', peer, wired_span_of(0, 0))->m = m;
}
static int rtx_msg(void* ctx, usz peer, int text, wired_span msg) {
  (void)ctx;
  rtx_add(&rtx_br, rtx_taking ? 'm' : 'x', peer, msg)->m = (usz)text;
  return rtx_taking;
}
/* wired_rtc_close reports the peer gone from inside the call. */
static void rtx_bye(void* ctx, usz peer) {
  (void)ctx;
  rtx_add(&rtx_br, 'c', peer, wired_span_of(0, 0));
  chatrtc_on_gone(&rtx_c, peer);
}
static int rtx_peer; /* what the next accept returns */
static int rtx_accept(
    void* ctx, u64 now_ms, wired_span offer, wired_obuf* answer) {
  (void)ctx;
  (void)now_ms;
  rtx_add(&rtx_br, 'a', (usz)rtx_peer, offer);
  wired_obuf_put(answer, wired_span_cstr(rtx_peer < 0 ? "junk" : "answer"));
  return rtx_peer;
}
static int rtx_reoffer_ok; /* what the next reoffer returns */
static int rtx_reoffer(
    void* ctx, u64 now_ms, usz peer, wired_span offer, wired_obuf* answer) {
  (void)ctx;
  (void)now_ms;
  rtx_add(&rtx_br, 'b', peer, offer);
  wired_obuf_put(answer, wired_span_cstr(rtx_reoffer_ok ? "again" : "junk"));
  return rtx_reoffer_ok;
}
static int rtx_wants = 1; /* what wants_video returns */
static u32 rtx_kbps[16];  /* send_kbps of each peer */
static int rtx_wants_video(void* ctx, usz peer, usz m) {
  (void)ctx;
  (void)peer;
  (void)m;
  return rtx_wants;
}
static u32 rtx_send_kbps(void* ctx, usz peer) {
  (void)ctx;
  return rtx_kbps[peer];
}
static int rtx_limit(void* ctx, usz peer, usz m, u32 kbps) {
  rtx_ev* e = rtx_add(&rtx_br, 'l', peer, wired_span_of(0, 0));
  (void)ctx;
  e->m  = m;
  e->ts = kbps;
  return 1;
}
static const chatrtc_media rtx_media = {
    0,          rtx_rtp,     rtx_skip,        rtx_ask,       rtx_msg,  rtx_bye,
    rtx_accept, rtx_reoffer, rtx_wants_video, rtx_send_kbps, rtx_limit};

/* --- the bridge's way into the real hub --- */
static void rtx_enter(void) { rtx_reentered += rtx_in_io != 0; }
static void rtx_open(void* ctx, wired_wt_session* s, wired_span path) {
  (void)ctx;
  rtx_enter();
  wired_moqt_on_session(&rtx_v.hub, s, path, wired_span_cstr("moqt-23"));
  chatpend_opened(&rtx_v.gate, s, path, 0);
}
static void rtx_stream(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  (void)ctx;
  rtx_enter();
  wired_moqt_on_stream_data(&rtx_v.hub, s, sid, d, fin);
}
static void rtx_dgram(void* ctx, wired_wt_session* s, wired_span d) {
  (void)ctx;
  rtx_enter();
  wired_moqt_on_datagram(&rtx_v.hub, s, d);
}
static void rtx_reset(void* ctx, wired_wt_session* s, u64 sid) {
  (void)ctx;
  rtx_enter();
  wired_moqt_on_stream_reset(&rtx_v.hub, s, sid, 1, 0);
}
static void rtx_closed(void* ctx, wired_wt_session* s) {
  (void)ctx;
  rtx_enter();
  chatpend_closed(&rtx_v.gate, s);
  wired_moqt_on_session_close(&rtx_v.hub, s);
}
static void rtx_aside(void* ctx, wired_wt_session* s) {
  (void)ctx;
  rtx_enter();
  chatroom_aside(&rtx_v.gate.rooms, s);
}
static void rtx_settle(void* ctx, int gone) {
  (void)ctx;
  rtx_enter();
  chatroom_settle(&rtx_v.gate.rooms, gone);
}
static const chatrtc_hub rtx_hub = {0,         rtx_open,  rtx_stream,
                                    rtx_dgram, rtx_reset, rtx_closed,
                                    rtx_aside, rtx_settle};

/* --- a hub that only records what it gets --- */
static void rtx_stub_open(void* ctx, wired_wt_session* s, wired_span path) {
  (void)ctx;
  (void)s;
  rtx_add(&rtx_up, 'o', 0, path);
}
static void rtx_stub_stream(
    void* ctx, wired_wt_session* s, u64 sid, wired_span d, int fin) {
  rtx_ev* e = rtx_add(&rtx_up, 's', 0, d);
  (void)ctx;
  (void)s;
  e->sid  = sid;
  e->flag = fin;
}
static void rtx_stub_dgram(void* ctx, wired_wt_session* s, wired_span d) {
  (void)ctx;
  (void)s;
  rtx_add(&rtx_up, 'd', 0, d);
}
static void rtx_stub_reset(void* ctx, wired_wt_session* s, u64 sid) {
  (void)ctx;
  (void)s;
  rtx_add(&rtx_up, 'z', 0, wired_span_of(0, 0))->sid = sid;
}
static void rtx_stub_closed(void* ctx, wired_wt_session* s) {
  (void)ctx;
  (void)s;
  rtx_add(&rtx_up, 'c', 0, wired_span_of(0, 0));
}
static void rtx_stub_aside(void* ctx, wired_wt_session* s) {
  (void)ctx;
  (void)s;
}
static void rtx_stub_settle(void* ctx, int gone) {
  (void)ctx;
  (void)gone;
}
static const chatrtc_hub rtx_stub = {
    0,
    rtx_stub_open,
    rtx_stub_stream,
    rtx_stub_dgram,
    rtx_stub_reset,
    rtx_stub_closed,
    rtx_stub_aside,
    rtx_stub_settle};

/* --- the hub's io: the bridge's sessions to the bridge, CHR_S(i) to the
 * native log --- */
static u64 rtx_nat_uni[WIRED_MOQTRUN_MAX_SESSIONS + 8];

static usz rtx_who(const wired_wt_session* s) {
  return (usz)((const u64*)(const void*)s - chr_sess);
}
static i64 rtx_io_uni(wired_wt_session* s, wired_span d, int fin) {
  i64 sid;
  if (chatrtc_owns(&rtx_c, s)) {
    rtx_in_io++;
    sid = chatrtc_uni(&rtx_c, s, d, fin);
    rtx_in_io--;
    return sid;
  }
  rtx_ev* e = rtx_add(&rtx_nat, 'u', rtx_who(s), d);
  e->sid    = 3 + 4 * rtx_nat_uni[rtx_who(s)]++;
  e->flag   = fin;
  return (i64)e->sid;
}
static i64 rtx_io_open_uni(wired_wt_session* s, wired_span d) {
  return rtx_io_uni(s, d, 0);
}
static i64 rtx_io_send_uni(wired_wt_session* s, wired_span d) {
  return rtx_io_uni(s, d, 1);
}
/* No fetching from a publisher, as for the frontend, which refuses them. */
static i64 rtx_io_bidi(wired_wt_session* s, wired_span d) {
  (void)s;
  (void)d;
  return -1;
}
static int rtx_io_send(wired_wt_session* s, u64 sid, wired_span d, int fin) {
  int ok;
  if (chatrtc_owns(&rtx_c, s)) {
    rtx_in_io++;
    ok = chatrtc_send(&rtx_c, s, sid, d, fin);
    rtx_in_io--;
    return ok;
  }
  rtx_ev* e = rtx_add(&rtx_nat, 's', rtx_who(s), d);
  e->sid    = sid;
  e->flag   = fin;
  return 1;
}
static int rtx_io_fin(wired_wt_session* s, u64 sid) {
  return rtx_io_send(s, sid, wired_span_of(0, 0), 1);
}
static int rtx_io_reset(wired_wt_session* s, u64 sid, u32 code) {
  (void)code;
  return rtx_io_send(s, sid, wired_span_of(0, 0), 1);
}
static int rtx_io_reply(wired_wt_session* s, u64 sid, wired_span d) {
  return rtx_io_send(s, sid, d, 0);
}
static int rtx_io_dgram(wired_wt_session* s, wired_span d) {
  int ok = 1;
  if (chatrtc_owns(&rtx_c, s)) {
    rtx_in_io++;
    ok = chatrtc_dgram(&rtx_c, s, d);
    rtx_in_io--;
  } else {
    rtx_add(&rtx_nat, 'd', rtx_who(s), d);
  }
  return ok;
}
static int rtx_io_close(wired_wt_session* s, u32 code, wired_span why) {
  if (!chatrtc_owns(&rtx_c, s)) {
    rtx_add(&rtx_nat, 'c', rtx_who(s), why)->ts = code;
    return 1;
  }
  return chatrtc_shut(&rtx_c, s, code, why);
}
static u64 rtx_io_sent(wired_wt_session* s) { return chatrtc_sent(&rtx_c, s); }
static usz rtx_io_budget(wired_wt_session* s) {
  (void)s;
  return (usz)-1;
}
static int rtx_io_hold(wired_wt_session* s, u64 sid, int hold) {
  (void)s;
  (void)sid;
  (void)hold;
  return 1;
}

static void rtx_rooms_close(
    void* ctx, wired_wt_session* s, u32 code, wired_span why) {
  (void)ctx;
  wired_moqt_close(&rtx_v.hub, s, code, why);
}

static void rtx_logs_clear(void) { rtx_br.n = rtx_nat.n = rtx_up.n = 0; }

static void rtx_step(u64 ms) {
  rtx_now += ms;
  wired_moqt_tick(&rtx_v.hub, rtx_now);
  chatgate_tick(&rtx_v.gate, rtx_now, CHR_T);
  chatrtc_step(&rtx_c, rtx_now);
}

static void rtx_steps(usz n, u64 ms) {
  while (n--) {
    rtx_step(ms);
  }
}

static void rtx_init_with(chatrtc_hub hub) {
  /* The first tick of the vectors' session is at RTX_EPOCH. */
  chatrtc_cfg cfg = {.epoch_ms = RTX_EPOCH - RTX_START};
  rtx_now         = RTX_START;
  rtx_in_io = rtx_reentered = 0;
  rtx_taking                = 1;
  rtx_reoffer_ok            = 1;
  rtx_wants                 = 1;
  bytes_memset(rtx_kbps, 0, sizeof rtx_kbps);
  bytes_memset(rtx_nat_uni, 0, sizeof rtx_nat_uni);
  rtx_logs_clear();
  chatrtc_init(&rtx_c, &cfg, hub, rtx_media);
}

/* A hub and gate as the server sets them up (chatsrv_hub.c), and p1's room
 * A, created by CHR_S(9), which holds one of its four seats; guests may
 * join unless auth. */
static void rtx_init(int auth) {
  chatroom_who w    = chr_create(CHR_RA, chrfx_pk1, "alice@d1.example", auth);
  usz          slot = 0;
  rtx_init_with(rtx_hub);
  bytes_memset(&rtx_v, 0, sizeof rtx_v);
  chatsrv_hub_setup(&rtx_v);
  rtx_v.hub.io = (wired_moqt_io){
      .open_bidi_stream  = rtx_io_bidi,
      .stream_send       = rtx_io_send,
      .send_uni          = rtx_io_send_uni,
      .open_uni_stream   = rtx_io_open_uni,
      .stream_fin        = rtx_io_fin,
      .stream_reset      = rtx_io_reset,
      .send_datagram     = rtx_io_dgram,
      .stream_hold       = rtx_io_hold,
      .send_budget       = rtx_io_budget,
      .close_session     = rtx_io_close,
      .stream_reply_open = rtx_io_reply,
      .bytes_sent        = rtx_io_sent};
  chatgate_init(&rtx_v.gate);
  rtx_v.gate.rooms.ports.close = rtx_rooms_close;
  rtx_v.gate.rooms.ports.ask   = chr_ask;
  rtx_v.gate.public_url        = "https://hub.example";
  chatsrv_hooks(&rtx_v);
  rtx_step(0);
  CHECK(chatroom_decide(&rtx_v.gate.rooms, &w, &slot) == CHATROOM_R_NONE);
  chatroom_enter(&rtx_v.gate.rooms, CHR_S(9), &w, slot);
  chatroom_verdict(&rtx_v.gate.rooms, 0, rtx_v.gate.rooms.room[0].nonce, 1);
}

/* --- sessions --- */

static chatrtc_sess* rtx_open_pub(const chatrtc_join* j) {
  chatrtc_sess* s = chatrtc_open(&rtx_c, rtx_now, j);
  if (s) {
    chatrtc_publish(&rtx_c, s);
  }
  return s;
}

static chatrtc_sess* rtx_try(u8 id, const char* path, const char* token) {
  chatrtc_join j = {
      .path  = wired_span_cstr(path),
      .room  = wired_span_cstr(CHR_RA),
      .token = wired_span_cstr(token),
      .id    = id};
  return rtx_open_pub(&j);
}

/* An offer whose first n of a0 a1 a2 c0 c1 c2 s0 s1 s2 are there, all of them
 * received. */
static const chatrtc_lines* rtx_lines(usz n) {
  static chatrtc_lines l;
  bytes_memset(&l, 0xff, sizeof l);
  for (usz i = 0; i < n; i++) {
    l.m[i] = (u8)i;
  }
  l.takes = (u16)((1u << n) - 1);
  return &l;
}

/* user<id> in room A through the bridge as peer `peer`, connected. */
static chatrtc_sess* rtx_join(u8 id, usz peer) {
  chatrtc_sess* s = rtx_try(id, chrfx_path_a1, "");
  CHECK(s && chatrtc_joined(s));
  chatrtc_bind(s, peer, rtx_lines(9));
  chatrtc_on_up(&rtx_c, peer);
  rtx_step(1);
  return s;
}

static void rtx_nat_send(usz i, u64 sid, wired_span d, int fin) {
  wired_moqt_on_stream_data(&rtx_v.hub, CHR_S(i), sid, d, fin);
}

/* CHR_S(1) as the browser user2 with the frontend's messages: SETUP, its
 * tracks, its announcement and the room's discovery. */
static void rtx_nat_join(void) {
  wired_span path = wired_span_cstr(chrfx_path_a1);
  wired_moqt_on_session(&rtx_v.hub, CHR_S(1), path, wired_span_cstr("moqt-23"));
  chatpend_opened(&rtx_v.gate, CHR_S(1), path, 0);
  rtx_nat_send(1, 2, RTX_SPAN(chatrtcv_setup_guest), 0);
  rtx_nat_send(1, 0, RTX_SPAN(chatrtcv_pub_chat), 0);
  rtx_nat_send(1, 4, RTX_SPAN(chatrtcv_pub_audio), 0);
  rtx_nat_send(1, 8, RTX_SPAN(chatrtcv_pub_camera), 0);
  rtx_nat_send(1, 12, RTX_SPAN(chatrtcv_pub_screen), 0);
  rtx_nat_send(1, 16, RTX_SPAN(chatrtcv_pubns), 0);
  rtx_nat_send(1, 20, RTX_SPAN(chatrtcv_subns), 0);
}

static void rtx_nat_leave(void) {
  chatpend_closed(&rtx_v.gate, CHR_S(1));
  wired_moqt_on_session_close(&rtx_v.hub, CHR_S(1));
}

static void rtx_nat_dgram(wired_span d) {
  wired_moqt_on_datagram(&rtx_v.hub, CHR_S(1), d);
}

/* An RTP packet of the browser's voice. */
static void rtx_voice(usz peer, u32 ssrc, u16 seq, u32 ts, wired_span opus) {
  rtp_hdr h = {.pt = 111, .seq = seq, .ts = ts, .ssrc = ssrc, .payload = opus};
  chatrtc_on_rtp(&rtx_c, peer, 0, &h);
}

static void rtx_frame(usz peer, usz m, wired_span vp8) {
  chatrtc_on_frame(&rtx_c, peer, m, vp8, 0);
}

/* One section of an offer. A audio, V video: sendrecv; a v: recvonly; s w:
 * sendonly audio and video; x y: stopped audio and video; D: the data
 * channel. */
static usz rtx_offer_section(char* b, usz cap, char kind, int i) {
  static const char audio[] = "Aasx", video[] = "Vvwy";
  const char*       dirs[] = {"sendrecv", "recvonly", "sendonly", "inactive"};
  int               v = 0, k = 0;
  if (kind == 'D') {
    return wired_snprintf(
        b, cap,
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        "c=IN IP4 0.0.0.0\r\na=mid:%d\r\na=sctp-port:5000\r\n",
        i);
  }
  while (audio[k] != kind && video[k] != kind) {
    k++;
  }
  v = video[k] == kind;
  return wired_snprintf(
      b, cap,
      "m=%s %d UDP/TLS/RTP/SAVPF %d\r\nc=IN IP4 0.0.0.0\r\na=mid:%d\r\n"
      "a=%s\r\na=rtcp-mux\r\na=rtpmap:%s\r\n%s",
      v ? "video" : "audio", k == 3 ? 0 : 9, v ? 96 : 111, i, dirs[k],
      v ? "96 VP8/90000" : "111 opus/48000/2",
      v ? "a=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\n" : "");
}

/* A POST body: first, a line feed and an offer with these sections. */
static wired_span rtx_offer_of(const char* first, const char* kinds) {
  static char b[8192];
  usz         n = wired_snprintf(
      b, sizeof b,
      "%s\nv=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
      "a=group:BUNDLE",
      first);
  for (int i = 0; kinds[i]; i++) {
    if (kinds[i] != 'x' && kinds[i] != 'y') {
      n += wired_snprintf(b + n, sizeof b - n, " %d", i);
    }
  }
  n += wired_snprintf(
      b + n, sizeof b - n,
      "\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789012345678901\r\n"
      "a=setup:actpass\r\na=fingerprint:sha-256 ");
  for (int i = 0; i < 32; i++) {
    n += wired_snprintf(b + n, sizeof b - n, i ? ":%02X" : "%02X", i);
  }
  n += wired_snprintf(b + n, sizeof b - n, "\r\n");
  for (int i = 0; kinds[i]; i++) {
    n += rtx_offer_section(b + n, sizeof b - n, kinds[i], i);
  }
  return wired_span_of((const u8*)b, n);
}

/* A browser's offer of na audio and nv video sections and, with data, a data
 * channel, every third one sending too; the line before it is the token's. */
static wired_span rtx_offer_body(const char* token, int na, int nv, int data) {
  char kinds[24];
  int  n = 0;
  for (; n < na + nv; n++) {
    kinds[n] = (n < na ? "Aa" : "Vv")[n % 3 != 0];
  }
  kinds[n]        = data ? 'D' : 0;
  kinds[n + data] = 0;
  return rtx_offer_of(token, kinds);
}

/* POST target for user<id> in room A. */
static wired_span rtx_target(int id) {
  static char b[256];
  return wired_span_of(
      (const u8*)b,
      wired_snprintf(b, sizeof b, "/rtc%s&id=user%d", chrfx_path_a1 + 1, id));
}

static const u8 rtx_opus[]  = {0xf8, 1, 2, 3}; /* the vectors' first frame */
static const u8 rtx_opus2[] = {0xf8, 9};       /* and second */

#endif
