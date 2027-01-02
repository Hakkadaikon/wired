#ifndef RTCPEER_FIXTURE_H
#define RTCPEER_FIXTURE_H

#include "app/webrtc/peer/wired_rtc.h"
#include "app/webrtc/stun/stun.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "test.h"
#include "tls/dtls_client.h"

/* A browser against wired_rtc: its checks are written with the STUN codec,
 * its DTLS is the client of dtls_client.h, and its media and messages use
 * srtp, rtp and rtcdc on its side. Those parts are pinned by their own
 * vectors and captures; the runs against Chrome and Firefox are recorded in
 * tasks/webrtc-cov-m9.md. */

#define RTCPET_PEERS 3
#define RTCPET_SENT 400

typedef struct {
  rtcaddr to;
  usz     n;
  u8      dscp;
  u8      b[WIRED_RTC_SEND_MAX];
} rtcpet_dg;

typedef struct {
  rtcaddr   at;
  char      ufrag[8], pwd[32];
  dtlst_cli c;
  int       v13;
  srtp      tx, rx;
  rtcdc     dc;
  int       chan; /* -1 = not open */
  /* ours, from the answer */
  char srv_ufrag[32], srv_pwd[64];
  u32  ssrc[RTCSDP_MEDIA_MAX]; /* a=ssrc of the answer */
  u16  seq[RTCSDP_MEDIA_MAX];
  int  peer;
  /* seen */
  int     stun_ok, stun_err, asked;
  u8      ask[200]; /* the last Binding request of the server */
  usz     ask_n;
  int     rtp_n, rtcp_n, bad;
  rtp_hdr rtp; /* the last RTP packet, into rtp_b */
  u8      rtp_b[1300], rtcp_b[1300];
  usz     rtcp_len;
  u8      heard_b[1 << 16]; /* all RTCP packets since rtcpet_listen */
  usz     heard_n;
  int     msgs, text;
  u8      msg[SCTP_MSG_MAX];
  usz     msg_n;
} rtcpet_br;

/* What the application heard. */
typedef struct {
  int ups, gones, rtps, frames, keys, keyreqs, msgs;
  usz peer, m; /* of the last call */
  usz gone[8];
  u32 rtp_ts;
  u16 rtp_seq;
  u8  rtp[1300];
  usz rtp_n;
  u8  frame[RTCPEER_FRAME_MAX];
  usz frame_n;
  u8  msg[SCTP_MSG_MAX];
  usz msg_n;
  int text;
} rtcpet_app;

static wired_rtc      rtcpet_r;
static wired_rtc_slot rtcpet_slots[RTCPET_PEERS];
static rtcpet_dg      rtcpet_out[RTCPET_SENT];
static usz            rtcpet_out_n;
static u64            rtcpet_bytes;
static u64            rtcpet_now;
static rtcpet_app     rtcpet_a;
static rtcpet_br      rtcpet_b1, rtcpet_b2;
static rtcpet_br*     rtcpet_cur;     /* whose DTLS client is in dtlst_c */
static u32            rtcpet_txid;    /* of the browsers' checks */
static usz            rtcpet_longest; /* datagram sent */
static int            rtcpet_rsize;   /* a=rtcp-rsize for audio, too */
static const char*    rtcpet_tls_id;  /* a=tls-id of the offers, 0 = none */
static char           rtcpet_sdp[20000];
static u8             rtcpet_ans[RTCSDP_ANSWER_MAX + 1];
static usz            rtcpet_ans_n;

/* What a test does inside a callback. */
static void (*rtcpet_in_up)(usz peer);
static void (*rtcpet_in_gone)(usz peer);
static void (*rtcpet_in_msg)(usz peer);
static void (*rtcpet_in_rtp)(usz peer);

static const rtcaddr rtcpet_a1 = {{203, 0, 113, 7}, 50001, 0};
static const rtcaddr rtcpet_a2 = {{203, 0, 113, 7}, 50002, 0};
static const rtcaddr rtcpet_x  = {{198, 51, 100, 66}, 6666, 0};

static wired_span rtcpet_cs(const char* s) { return wired_span_cstr(s); }

/* ---- the application ---- */

static void rtcpet_call(void (*fn)(usz), usz peer) {
  if (fn) {
    fn(peer);
  }
}

static void rtcpet_on_up(void* ctx, usz peer) {
  (void)ctx;
  rtcpet_a.ups++;
  rtcpet_a.peer = peer;
  rtcpet_call(rtcpet_in_up, peer);
}

static void rtcpet_on_gone(void* ctx, usz peer) {
  (void)ctx;
  rtcpet_a.gone[rtcpet_a.gones++ & 7] = peer;
  rtcpet_call(rtcpet_in_gone, peer);
}

static void rtcpet_on_rtp(void* ctx, usz peer, usz m, const rtp_hdr* h) {
  (void)ctx;
  rtcpet_a.rtps++;
  rtcpet_a.peer    = peer;
  rtcpet_a.m       = m;
  rtcpet_a.rtp_ts  = h->ts;
  rtcpet_a.rtp_seq = h->seq;
  rtcpet_a.rtp_n   = h->payload.n;
  bytes_memcpy(rtcpet_a.rtp, h->payload.p, h->payload.n);
  rtcpet_call(rtcpet_in_rtp, peer);
}

static void rtcpet_on_frame(
    void* ctx, usz peer, usz m, wired_span vp8, int key) {
  (void)ctx;
  rtcpet_a.frames++;
  rtcpet_a.keys += key;
  rtcpet_a.peer    = peer;
  rtcpet_a.m       = m;
  rtcpet_a.frame_n = vp8.n;
  bytes_memcpy(rtcpet_a.frame, vp8.p, vp8.n);
}

static void rtcpet_on_keyreq(void* ctx, usz peer, usz m) {
  (void)ctx;
  rtcpet_a.keyreqs++;
  rtcpet_a.peer = peer;
  rtcpet_a.m    = m;
}

static void rtcpet_on_msg(void* ctx, usz peer, int text, wired_span msg) {
  (void)ctx;
  rtcpet_a.msgs++;
  rtcpet_a.peer  = peer;
  rtcpet_a.text  = text;
  rtcpet_a.msg_n = msg.n;
  bytes_memcpy(rtcpet_a.msg, msg.p, msg.n);
  rtcpet_call(rtcpet_in_msg, peer);
}

static void rtcpet_send(void* ctx, const rtcaddr* to, u8 dscp, wired_span dg) {
  rtcpet_dg* d = &rtcpet_out[rtcpet_out_n];
  (void)ctx;
  d->dscp = dscp;
  CHECK(dg.n > 0 && rtcpet_out_n < RTCPET_SENT - 1);
  /* records of messages only, and no larger than IPv6 takes */
  CHECK(dg.n <= (dg.p[0] - 20u < 44 ? 1500 - 48 : WIRED_RTC_MTU));
  rtcpet_bytes += dg.n;
  rtcpet_longest = u64_max(rtcpet_longest, dg.n);
  d->to          = *to;
  d->n           = dg.n;
  bytes_memcpy(d->b, dg.p, dg.n);
  rtcpet_out_n += rtcpet_out_n < RTCPET_SENT - 1;
}

static wired_rtc_cfg rtcpet_cfg(void) {
  return (wired_rtc_cfg){
      .priv     = dtlsfx_srv_priv,
      .cert     = {dtlsfx_srv_cert, sizeof dtlsfx_srv_cert},
      .addr     = {{{192, 0, 2, 1}, 4433, 0}, {{0x20, 1, 0xd, 0xb8}, 4433, 1}},
      .addr_n   = 2,
      .epoch_ms = 1798000000000,
      .send     = rtcpet_send,
      .cb       = {
          0, rtcpet_on_up, rtcpet_on_gone, rtcpet_on_rtp, rtcpet_on_frame,
          rtcpet_on_keyreq, rtcpet_on_msg}};
}

/* ---- the offer ---- */

/* A browser that talks: audio and video both ways (m 0, 1), a second video
 * both ways (2), audio and video it only receives (3, 4), data (5). */
static const char rtcpet_all[] = "AVVavd";

/* What of an offer's sections a test can change. */
typedef struct {
  unsigned    ver;                      /* of o= */
  unsigned    sess;                     /* its session id */
  unsigned    opus;                     /* payload type of Opus */
  unsigned    vp8;                      /* and of VP8 */
  unsigned    ext;                      /* ID of the MID header extension */
  unsigned    sctp;                     /* a=sctp-port */
  unsigned    max_msg;                  /* a=max-message-size */
  unsigned    pacing;                   /* a=ice-pacing, 0 = none */
  unsigned    remb;                     /* goog-remb for video */
  const char* ice_opt;                  /* a=ice-options, 0 = none */
  unsigned    mid_up[RTCSDP_MEDIA_MAX]; /* mid of section i is i + this */
} rtcpet_sdp_opt;

static rtcpet_sdp_opt rtcpet_o;

static int rtcpet_is_video(char k) { return k == 'V' || k == 'v' || k == 'j'; }
static int rtcpet_br_sends(char k) { return k == 'A' || k == 'V' || k == 's'; }
static int rtcpet_srv_sends(char k) {
  return k == 'A' || k == 'V' || k == 'a' || k == 'v';
}

static const char* rtcpet_dir(char k) {
  return k == 'i' || k == 'j'  ? "inactive"
         : !rtcpet_br_sends(k) ? "recvonly"
         : rtcpet_srv_sends(k) ? "sendrecv"
                               : "sendonly";
}

static unsigned rtcpet_mid(usz i) { return (unsigned)i + rtcpet_o.mid_up[i]; }

static usz rtcpet_put_media(char* o, usz cap, char k, usz i) {
  usz n = 0;
  n += (usz)snprintf(
      o + n, cap - n,
      "a=extmap:%u urn:ietf:params:rtp-hdrext:sdes:mid\r\na=%s\r\n"
      "a=rtcp-mux\r\n%s",
      rtcpet_o.ext, rtcpet_dir(k),
      rtcpet_is_video(k) || rtcpet_rsize ? "a=rtcp-rsize\r\n" : "");
  if (rtcpet_is_video(k)) {
    unsigned t = rtcpet_o.vp8;
    n += (usz)snprintf(
        o + n, cap - n,
        "a=rtpmap:%u VP8/90000\r\na=rtcp-fb:%u nack\r\n"
        "a=rtcp-fb:%u nack pli\r\na=rtcp-fb:%u ccm fir\r\n",
        t, t, t, t);
    n += rtcpet_o.remb
             ? (usz)snprintf(o + n, cap - n, "a=rtcp-fb:%u goog-remb\r\n", t)
             : 0;
  } else {
    n += (usz)snprintf(
        o + n, cap - n, "a=rtpmap:%u opus/48000/2\r\n", rtcpet_o.opus);
  }
  if (rtcpet_br_sends(k)) {
    n += (usz)snprintf(
        o + n, cap - n, "a=ssrc:%u cname:br\r\n", 1000 + (unsigned)i);
  }
  return n;
}

static usz rtcpet_put_ice(char* o, usz cap) {
  usz n = 0;
  if (rtcpet_o.ice_opt) {
    n +=
        (usz)snprintf(o + n, cap - n, "a=ice-options:%s\r\n", rtcpet_o.ice_opt);
  }
  if (rtcpet_o.pacing) {
    n += (usz)snprintf(o + n, cap - n, "a=ice-pacing:%u\r\n", rtcpet_o.pacing);
  }
  return n;
}

static usz rtcpet_put_section(
    char* o, usz cap, const rtcpet_br* b, char k, usz i, const char* fps) {
  usz n = 0;
  if (k == 'x') {
    return (usz)snprintf(
        o, cap,
        "m=audio 0 UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 0.0.0.0\r\na=mid:%u\r\n",
        rtcpet_mid(i));
  }
  if (k == 'd') {
    n += (usz)snprintf(
        o, cap, "m=application 9 UDP/DTLS/SCTP webrtc-datachannel");
  } else {
    n += (usz)snprintf(
        o, cap, "m=%s 9 UDP/TLS/RTP/SAVPF %u",
        rtcpet_is_video(k) ? "video" : "audio",
        rtcpet_is_video(k) ? rtcpet_o.vp8 : rtcpet_o.opus);
  }
  n += (usz)snprintf(
      o + n, cap - n,
      "\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:%s\r\na=ice-pwd:%s\r\n"
      "a=fingerprint:sha-256 %s\r\na=setup:actpass\r\na=mid:%u\r\n",
      b->ufrag, b->pwd, fps, rtcpet_mid(i));
  if (rtcpet_tls_id) {
    n += (usz)snprintf(o + n, cap - n, "a=tls-id:%s\r\n", rtcpet_tls_id);
  }
  if (k != 'd') {
    return n + rtcpet_put_media(o + n, cap - n, k, i);
  }
  return n + (usz)snprintf(
                 o + n, cap - n, "a=sctp-port:%u\r\na=max-message-size:%u\r\n",
                 rtcpet_o.sctp, rtcpet_o.max_msg);
}

/* Each letter a section: A, V both ways, a, v only to the browser, s audio
 * only from it, i audio and j video neither way, d data, x rejected (port 0).
 * fp of the fingerprint: which certificate. */
static usz rtcpet_offer(const rtcpet_br* b, const char* kinds, const u8* fp) {
  char  fps[100];
  char* o   = rtcpet_sdp;
  usz   cap = sizeof rtcpet_sdp, n = 0;
  for (usz i = 0; i < 32; i++) {
    snprintf(fps + 3 * i, 4, "%02X:", fp[i]);
  }
  fps[95] = 0;
  n += (usz)snprintf(
      o + n, cap - n,
      "v=0\r\no=- %u %u IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE",
      rtcpet_o.sess, rtcpet_o.ver);
  for (usz i = 0; kinds[i]; i++) {
    if (kinds[i] != 'x') {
      n += (usz)snprintf(o + n, cap - n, " %u", rtcpet_mid(i));
    }
  }
  n += (usz)snprintf(o + n, cap - n, "\r\n");
  n += rtcpet_put_ice(o + n, cap - n);
  for (usz i = 0; kinds[i]; i++) {
    n += rtcpet_put_section(o + n, cap - n, b, kinds[i], i, fps);
  }
  return n;
}

/* The value after the i-th (from 0) occurrence of key in the answer. */
static const char* rtcpet_attr(const char* key, int i) {
  const char* p = (const char*)rtcpet_ans;
  usz         k = wired_cstr_len(key);
  for (; *p; p++) {
    if (bytes_span_eq(
            wired_span_of((const u8*)p, wired_cstr_nlen(p, k)),
            rtcpet_cs(key)) &&
        i-- == 0) {
      return p + k;
    }
  }
  return 0;
}

static void rtcpet_word(char* out, usz cap, const char* p) {
  usz n = 0;
  while (p && p[n] > ' ' && n < cap - 1) {
    out[n] = p[n];
    n++;
  }
  out[n] = 0;
}

/* ICE credentials and SSRCs of the answer. */
static void rtcpet_learn(rtcpet_br* b, const char* kinds) {
  int k = 0;
  rtcpet_word(
      b->srv_ufrag, sizeof b->srv_ufrag, rtcpet_attr("a=ice-ufrag:", 0));
  rtcpet_word(b->srv_pwd, sizeof b->srv_pwd, rtcpet_attr("a=ice-pwd:", 0));
  for (usz i = 0; kinds[i]; i++) {
    int         has = rtcpet_srv_sends(kinds[i]);
    const char* p   = has ? rtcpet_attr("a=ssrc:", k) : 0;
    b->ssrc[i]      = 0;
    for (; p && *p >= '0' && *p <= '9'; p++) {
      b->ssrc[i] = b->ssrc[i] * 10 + (u32)(*p - '0');
    }
    k += has;
  }
}

static int rtcpet_accept_as(rtcpet_br* b, const char* kinds, const u8* fp) {
  wired_obuf o = obuf_of(rtcpet_ans, RTCSDP_ANSWER_MAX);
  usz        n = rtcpet_offer(b, kinds, fp);
  int        p = wired_rtc_accept(
      &rtcpet_r, rtcpet_now, wired_span_of((const u8*)rtcpet_sdp, n), &o);
  rtcpet_ans[o.len] = 0;
  rtcpet_ans_n      = o.len;
  return p;
}

static int rtcpet_accept(rtcpet_br* b, const char* kinds) {
  b->peer = rtcpet_accept_as(b, kinds, dtlsfx_cli_fp);
  if (b->peer >= 0) {
    rtcpet_learn(b, kinds);
  }
  return b->peer;
}

/* ---- the browser's side of the wire ---- */

static void rtcpet_feed(const rtcaddr* from, wired_span dg) {
  static u8 b[4096];
  bytes_memcpy(b, dg.p, dg.n);
  wired_rtc_on_udp(&rtcpet_r, rtcpet_now, from, wired_mspan_of(b, dg.n));
}

static void rtcpet_from_dtls(const u8* p, usz n) {
  rtcpet_feed(&rtcpet_cur->at, wired_span_of(p, n));
}

/* Make b's DTLS client the one in dtlst_c. */
static void rtcpet_use(rtcpet_br* b) {
  if (rtcpet_cur == b) {
    return;
  }
  if (rtcpet_cur) {
    rtcpet_cur->c = dtlst_c;
  }
  dtlst_c    = b->c;
  rtcpet_cur = b;
}

typedef struct {
  int         nominate;
  u32         tx; /* 0 = a new transaction */
  const char* pwd;
  const char* ufrag;
  int         no_mac;
} rtcpet_chk;

static u8  rtcpet_req[200]; /* the last check */
static usz rtcpet_req_n;

static wired_span rtcpet_check_dg(const rtcpet_br* b, rtcpet_chk k) {
  wired_obuf  o      = obuf_of(rtcpet_req, sizeof rtcpet_req);
  u8          tx[12] = {1}, v[8] = {0x6e, 0, 1, 0xff, 1, 2, 3, 4};
  char        user[64];
  const char* name = k.ufrag ? k.ufrag : b->srv_ufrag;
  stun_w      w;
  snprintf(user, sizeof user, "%s:%s", name, b->ufrag);
  be_put_be32(tx + 8, k.tx ? k.tx : ++rtcpet_txid);
  stun_w_open(&w, &o, STUN_BINDING_REQUEST, tx);
  stun_w_attr(&w, STUN_USERNAME, rtcpet_cs(user));
  stun_w_attr(&w, STUN_PRIORITY, wired_span_of(v, 4));
  stun_w_attr(&w, STUN_ICE_CONTROLLING, wired_span_of(v, 8));
  if (k.nominate) {
    stun_w_attr(&w, STUN_USE_CANDIDATE, wired_span_of(0, 0));
  }
  if (!k.no_mac) {
    stun_w_mac(
        &w, STUN_MESSAGE_INTEGRITY, rtcpet_cs(k.pwd ? k.pwd : b->srv_pwd));
  }
  CHECK(stun_w_close(&w));
  rtcpet_req_n = o.len;
  return wired_span_of(rtcpet_req, o.len);
}

static void rtcpet_check(rtcpet_br* b, const rtcaddr* from, rtcpet_chk k) {
  rtcpet_feed(from, rtcpet_check_dg(b, k));
}

static void rtcpet_nominate(rtcpet_br* b, const rtcaddr* from) {
  rtcpet_check(b, from, (rtcpet_chk){.nominate = 1});
}

/* ---- the browser reads ---- */

static void rtcpet_read_stun(rtcpet_br* b, wired_span dg) {
  CHECK(stun_ok(dg));
  if (stun_type(dg) == STUN_BINDING_REQUEST) {
    b->asked++;
    b->ask_n = dg.n;
    bytes_memcpy(b->ask, dg.p, dg.n);
  } else {
    b->stun_ok += stun_type(dg) == STUN_BINDING_SUCCESS;
    b->stun_err += stun_type(dg) == STUN_BINDING_ERROR;
  }
}

static const rtcdc_io* rtcpet_dio(rtcpet_br* b);

static void rtcpet_read_dtls(rtcpet_br* b, wired_span dg) {
  rtcpet_use(b);
  dtlst_c.app_n  = 0;
  dtlst_w.n      = 1;
  dtlst_w.len[0] = dg.n;
  dtlst_w.bytes += dg.n;
  bytes_memcpy(dtlst_w.dg[0], dg.p, dg.n);
  dtlst_read();
  if (dtlst_c.app_n) {
    rtcdc_on_packet(
        &b->dc, rtcpet_now, wired_span_of(dtlst_c.app, dtlst_c.app_n),
        rtcpet_dio(b));
  }
}

/* The last RTCP datagram may have come after the one a test waits for, so it
 * looks through them all. */
static void rtcpet_hear(rtcpet_br* b, usz n) {
  if (b->heard_n + n > sizeof b->heard_b) {
    b->heard_n = 0;
  }
  bytes_memcpy(b->heard_b + b->heard_n, b->rtcp_b, n);
  b->heard_n += n;
}

static void rtcpet_listen(rtcpet_br* b) { b->heard_n = 0; }

static wired_span rtcpet_heard(const rtcpet_br* b) {
  return wired_span_of(b->heard_b, b->heard_n);
}

static void rtcpet_read_srtp(rtcpet_br* b, wired_span dg) {
  usz n = dg.n;
  if (rtp_is_rtcp(dg)) {
    bytes_memcpy(b->rtcp_b, dg.p, n);
    if (srtcp_unprotect(&b->rx, b->rtcp_b, &n)) {
      b->rtcp_n++;
      b->rtcp_len = n;
      rtcpet_hear(b, n);
      return;
    }
  } else {
    bytes_memcpy(b->rtp_b, dg.p, n);
    if (srtp_unprotect(&b->rx, b->rtp_b, &n)) {
      b->rtp_n++;
      CHECK(rtp_parse(wired_span_of(b->rtp_b, n), &b->rtp));
      return;
    }
  }
  b->bad++;
}

static void rtcpet_read(rtcpet_br* b, wired_span dg) {
  if (dg.p[0] < 4) {
    rtcpet_read_stun(b, dg);
  } else if (dg.p[0] < 64) {
    rtcpet_read_dtls(b, dg);
  } else {
    rtcpet_read_srtp(b, dg);
  }
}

/* Longest datagram the path to the browser carries. */
static usz rtcpet_path = 1 << 16;

/* Deliver what was sent to b->at, and what it makes b send, until all is
 * quiet. What went elsewhere is forgotten. */
static void rtcpet_pump(rtcpet_br* b) {
  static rtcpet_dg d;
  for (usz i = 0; i < rtcpet_out_n; i++) {
    d = rtcpet_out[i];
    if (rtcaddr_eq(&d.to, &b->at) && d.n <= rtcpet_path) {
      rtcpet_read(b, wired_span_of(d.b, d.n));
    }
  }
  rtcpet_out_n = 0;
}

/* Datagrams waiting for an address. */
static usz rtcpet_to(const rtcaddr* a) {
  usz n = 0;
  for (usz i = 0; i < rtcpet_out_n; i++) {
    n += (usz)rtcaddr_eq(&rtcpet_out[i].to, a);
  }
  return n;
}

static void rtcpet_drop(void) { rtcpet_out_n = 0; }

/* ms later in steps of 10. */
static void rtcpet_wait(rtcpet_br* b, u64 ms) {
  for (u64 end = rtcpet_now + ms; rtcpet_now < end;) {
    rtcpet_now += u64_min(10, end - rtcpet_now);
    wired_rtc_tick(&rtcpet_r, rtcpet_now);
    rtcpet_pump(b);
    if (b->chan != -2) {
      rtcdc_tick(&b->dc, rtcpet_now, rtcpet_dio(b));
      rtcpet_pump(b);
    }
  }
}

/* ---- the browser's data channel ---- */

static void rtcpet_dc_send(void* ctx, wired_span pkt) {
  rtcpet_use(ctx);
  dtlst_put_rec(23, dtlst_c.tx, pkt);
}
static void rtcpet_dc_up(void* ctx) { (void)ctx; }
static void rtcpet_dc_down(void* ctx, int why) {
  rtcpet_br* b = ctx;
  (void)why;
  b->chan = -1;
}
static void rtcpet_dc_open(void* ctx, u16 sid, wired_span l, wired_span pr) {
  rtcpet_br* b = ctx;
  (void)l;
  (void)pr;
  b->chan = sid;
}
static void rtcpet_dc_msg(void* ctx, u16 sid, int text, wired_span msg) {
  rtcpet_br* b = ctx;
  (void)sid;
  b->msgs++;
  b->text  = text;
  b->msg_n = msg.n;
  bytes_memcpy(b->msg, msg.p, msg.n);
}
static void rtcpet_dc_close(void* ctx, u16 sid) {
  rtcpet_br* b = ctx;
  (void)sid;
  b->chan = -1;
}

static const rtcdc_io* rtcpet_dio(rtcpet_br* b) {
  static rtcdc_io io;
  io = (rtcdc_io){
      b,
      rtcpet_dc_send,
      rtcpet_dc_up,
      rtcpet_dc_down,
      rtcpet_dc_open,
      rtcpet_dc_msg,
      rtcpet_dc_close};
  return &io;
}

/* ---- the browser's DTLS ---- */

static void rtcpet_dtls_start(rtcpet_br* b, int v13) {
  rtcpet_use(b);
  dtlst_start(v13);
  dtlst_to           = rtcpet_from_dtls;
  dtlst_c.random[31] = (u8)b->at.port;
  b->v13             = v13;
}

static void rtcpet_to_flight(rtcpet_br* b, int v13) {
  rtcpet_dtls_start(b, v13);
  dtlst_hello();
  rtcpet_pump(b);
}

static void rtcpet_answer_cert(rtcpet_br* b, wired_span der, const u8* priv) {
  rtcpet_use(b);
  dtlst_cert(der);
  if (!dtlst_c.v13) {
    dtlst_kex();
  }
  dtlst_verify(priv, 0x0403);
  dtlst_ccs();
}

static void rtcpet_to_finished(rtcpet_br* b) {
  rtcpet_answer_cert(
      b, wired_span_of(dtlsfx_cli_cert, sizeof dtlsfx_cli_cert),
      dtlsfx_cli_priv);
}

static void rtcpet_keys(rtcpet_br* b) {
  const u8* k    = dtlst_c.srtp_km;
  usz       salt = dtlst_c.profile == 7 ? 12 : 14;
  CHECK(srtp_init(&b->tx, dtlst_c.profile, k, k + 32));
  CHECK(srtp_init(&b->rx, dtlst_c.profile, k + 16, k + 32 + salt));
}

static void rtcpet_finish(rtcpet_br* b) {
  rtcpet_use(b);
  dtlst_fin(0);
  rtcpet_keys(b);
  rtcpet_pump(b);
}

/* From the nominated address to up. */
static void rtcpet_dtls(rtcpet_br* b, int v13) {
  rtcpet_to_flight(b, v13);
  rtcpet_to_finished(b);
  rtcpet_finish(b);
}

/* ---- the path check ---- */

/* The browser answers the last Binding request of the server. */
static void rtcpet_reply_as(
    const rtcpet_br* b, const rtcaddr* from, const char* pwd, u16 type) {
  u8         buf[200];
  wired_obuf o = obuf_of(buf, sizeof buf);
  stun_w     w;
  CHECK(b->ask_n > 20);
  stun_w_open(&w, &o, type, b->ask + 8);
  stun_w_xaddr(&w, &rtcpet_r.cfg.addr[0]);
  stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, rtcpet_cs(pwd));
  CHECK(stun_w_close(&w));
  rtcpet_feed(from, wired_span_of(buf, o.len));
}

static void rtcpet_answer_with(
    const rtcpet_br* b, const rtcaddr* from, const char* pwd) {
  rtcpet_reply_as(b, from, pwd, STUN_BINDING_SUCCESS);
}

static void rtcpet_answer(const rtcpet_br* b, const rtcaddr* from) {
  rtcpet_answer_with(b, from, b->pwd);
}

/* ---- starting ---- */

static void rtcpet_browser(rtcpet_br* b, const rtcaddr* at, const char* ufrag) {
  bytes_memset(b, 0, sizeof *b);
  b->at   = *at;
  b->chan = -2;
  snprintf(b->ufrag, sizeof b->ufrag, "%s", ufrag);
  snprintf(b->pwd, sizeof b->pwd, "%s-remote-password-2345", ufrag);
  for (usz i = 0; b->pwd[i]; i++) {
    b->pwd[i] = b->pwd[i] == '-' ? '+' : b->pwd[i];
  }
}

static void rtcpet_reset(void) {
  const wired_rtc_cfg cfg = rtcpet_cfg();
  bytes_memset(&rtcpet_a, 0, sizeof rtcpet_a);
  rtcpet_out_n   = 0;
  rtcpet_bytes   = 0;
  rtcpet_longest = 0;
  rtcpet_now     = 100000;
  rtcpet_cur     = 0;
  rtcpet_rsize   = 1;
  rtcpet_tls_id  = 0;
  rtcpet_o       = (rtcpet_sdp_opt){
      .ver     = 2,
      .sess    = 77,
      .opus    = 111,
      .vp8     = 96,
      .ext     = 4,
      .sctp    = 5000,
      .max_msg = 262144};
  rtcpet_in_up = rtcpet_in_gone = rtcpet_in_msg = rtcpet_in_rtp = 0;
  rtcpet_browser(&rtcpet_b1, &rtcpet_a1, "Br1u");
  rtcpet_browser(&rtcpet_b2, &rtcpet_a2, "Br2u");
  CHECK(wired_rtc_init(&rtcpet_r, &cfg, rtcpet_slots, RTCPET_PEERS));
}

/* Nominate the first address, which the server then asks. */
static void rtcpet_choose(rtcpet_br* b) {
  rtcpet_nominate(b, &b->at);
  rtcpet_pump(b);
  CHECK(b->asked == 1);
}

static void rtcpet_choose_proven(rtcpet_br* b) {
  rtcpet_choose(b);
  rtcpet_answer(b, &b->at);
  b->asked = 0;
}

/* Accepted and nominated. */
static void rtcpet_selected(rtcpet_br* b, const char* kinds) {
  CHECK(rtcpet_accept(b, kinds) >= 0);
  rtcpet_choose_proven(b);
}

static void rtcpet_connect_v(rtcpet_br* b, const char* kinds, int v13) {
  int ups = rtcpet_a.ups;
  rtcpet_selected(b, kinds);
  rtcpet_dtls(b, v13);
  CHECK(rtcpet_a.ups == ups + 1 && rtcpet_a.peer == (usz)b->peer);
}

static void rtcpet_connect(rtcpet_br* b, const char* kinds) {
  rtcpet_connect_v(b, kinds, 1);
}

/* Open the data channel from the browser's SCTP port to the server's. */
static void rtcpet_channel_at(rtcpet_br* b, u16 from, u16 to) {
  const sctp_cfg cfg = {
      .local_port = from, .remote_port = to, .max_msg = 262144, .zero_csum = 1};
  const rtcdc_opt opt = {0, 0, 0, 0};
  b->chan             = -1;
  CHECK(rtcdc_init(&b->dc, &cfg, 1));
  rtcdc_connect(&b->dc, rtcpet_now, rtcpet_dio(b));
  rtcpet_wait(b, 50);
  CHECK(
      rtcdc_open(
          &b->dc, rtcpet_now, &opt, rtcpet_cs("chat"), rtcpet_cs(""),
          rtcpet_dio(b)) >= 0);
  rtcpet_wait(b, 50);
  CHECK(b->chan >= 0);
}

/* Up, with the data channel open. */
static void rtcpet_channel(rtcpet_br* b) { rtcpet_channel_at(b, 5000, 5000); }

/* A new peer for each test. */
static void rtcpet_up(const char* kinds) {
  rtcpet_reset();
  rtcpet_connect(&rtcpet_b1, kinds);
  rtcpet_drop();
}

/* ---- the browser's media ---- */

static u8  rtcpet_pkt[1400]; /* the last one, protected */
static usz rtcpet_pkt_n;

/* An RTP packet on section m; mid = 0 leaves the MID out. */
static wired_span rtcpet_rtp_dg(rtcpet_br* b, usz m, rtp_hdr h, int mid) {
  wired_obuf o    = obuf_of(rtcpet_pkt, sizeof rtcpet_pkt);
  u8         e[2] = {0x40, (u8)('0' + rtcpet_mid(m))};
  if (mid) {
    h.ext_profile = 0xbede;
    h.ext         = wired_span_of(e, 2);
  }
  CHECK(rtp_write(&h, &o));
  CHECK(srtp_protect(&b->tx, o.p, &o.len, o.cap));
  rtcpet_pkt_n = o.len;
  return wired_span_of(o.p, o.len);
}

static rtp_hdr rtcpet_audio(rtcpet_br* b, usz m, const char* s) {
  return (rtp_hdr){
      .pt      = (u8)rtcpet_o.opus,
      .seq     = b->seq[m]++,
      .ts      = b->seq[m] * 960u,
      .ssrc    = 1000 + (u32)m,
      .payload = rtcpet_cs(s)};
}

static void rtcpet_say(rtcpet_br* b, const rtcaddr* from, const char* s) {
  rtcpet_feed(from, rtcpet_rtp_dg(b, 0, rtcpet_audio(b, 0, s), 0));
}

/* An RTCP compound or feedback. */
static void rtcpet_rtcp(rtcpet_br* b, wired_obuf* o) {
  CHECK(srtcp_protect(&b->tx, o->p, &o->len, o->cap));
  rtcpet_feed(&b->at, wired_span_of(o->p, o->len));
}

/* The browser moves: it nominates from the new address and answers there. */
static void rtcpet_move(rtcpet_br* b, const rtcaddr* to) {
  b->asked = 0;
  b->at    = *to;
  rtcpet_nominate(b, to);
  rtcpet_pump(b);
  CHECK(b->asked == 1);
  rtcpet_answer(b, to);
}

/* ---- comparisons ---- */

static rtcpeer* rtcpet_slot(const rtcpet_br* b) {
  return &rtcpet_slots[(usz)b->peer % WIRED_RTC_PEERS_MAX];
}

static int rtcpet_selected_is(const rtcpet_br* b, const rtcaddr* a) {
  rtcaddr s;
  return icelite_selected(&rtcpet_slot(b)->g.ice, &s) && rtcaddr_eq(&s, a);
}

static int rtcpet_pending_is(const rtcpet_br* b, const rtcaddr* a) {
  rtcaddr s;
  return icelite_pending(&rtcpet_slot(b)->g.ice, &s) && rtcaddr_eq(&s, a);
}

static int rtcpet_used(void) {
  int n = 0;
  for (usz i = 0; i < RTCPET_PEERS; i++) {
    n += rtcpet_slots[i].used;
  }
  return n;
}

static int rtcpet_sends(const rtcpet_br* b, const char* s) {
  return wired_rtc_send_rtp(&rtcpet_r, (usz)b->peer, 0, 960, 0, rtcpet_cs(s));
}

/* Everything the peer decides with, and what the application and the
 * network saw. */
typedef struct {
  rtcaddr sel, pend;
  int     has_sel, has_pend, state, used, up;
  u64     heard;
  usz     step, out;
  int     calls;
} rtcpet_snap;

static int rtcpet_calls(void) {
  return rtcpet_a.ups + rtcpet_a.gones + rtcpet_a.rtps + rtcpet_a.frames +
         rtcpet_a.keyreqs + rtcpet_a.msgs;
}

static rtcpet_snap rtcpet_look(const rtcpet_br* b) {
  const rtcpeer* p = rtcpet_slot(b);
  rtcpet_snap    s;
  bytes_memset(&s, 0, sizeof s);
  s.has_sel  = icelite_selected(&p->g.ice, &s.sel);
  s.has_pend = icelite_pending(&p->g.ice, &s.pend);
  s.state    = dtls_state(&p->g.dtls);
  s.step     = p->g.dtls.step;
  s.used     = p->used;
  s.up       = p->g.up;
  s.heard    = p->g.ice.sel.heard_ms;
  s.out      = rtcpet_out_n;
  s.calls    = rtcpet_calls();
  return s;
}

static int rtcpet_same_but_out(const rtcpet_snap* a, const rtcpet_snap* b) {
  rtcpet_snap x = *a, y = *b;
  x.out = y.out = 0;
  return x.has_sel == y.has_sel && x.has_pend == y.has_pend &&
         (!x.has_sel || rtcaddr_eq(&x.sel, &y.sel)) &&
         (!x.has_pend || rtcaddr_eq(&x.pend, &y.pend)) && x.state == y.state &&
         x.step == y.step && x.used == y.used && x.up == y.up &&
         x.heard == y.heard && x.calls == y.calls;
}

/* ---- steps several tests share ---- */

/* The datagram of the next ClientHello, kept. */
static u8  rtcpet_kept[1400];
static usz rtcpet_kept_n;

static void rtcpet_keep(const u8* p, usz n) {
  bytes_memcpy(rtcpet_kept, p, n);
  rtcpet_kept_n = n;
}

static void rtcpet_hello_keep(rtcpet_br* b) {
  rtcpet_dtls_start(b, 1);
  dtlst_to = rtcpet_keep;
  dtlst_hello();
  dtlst_to = rtcpet_from_dtls;
}

static void rtcpet_hello_again(void) {
  rtcpet_feed(&rtcpet_a1, wired_span_of(rtcpet_kept, rtcpet_kept_n));
}

/* Bring b1 to stage 0 ice, 1 selected, 2 in the handshake, 3 up. */
static void rtcpet_stage(int stage) {
  rtcpet_reset();
  CHECK(rtcpet_accept(&rtcpet_b1, rtcpet_all) >= 0);
  if (stage > 0) {
    rtcpet_choose_proven(&rtcpet_b1);
  }
  if (stage > 1) {
    rtcpet_to_flight(&rtcpet_b1, 1);
  }
  if (stage > 2) {
    rtcpet_to_finished(&rtcpet_b1);
    rtcpet_finish(&rtcpet_b1);
  }
  rtcpet_drop();
}

static const rtcaddr* const rtcpet_from[3] = {
    &rtcpet_a1, &rtcpet_a2, &rtcpet_x};

static int rtcpet_reoffer(rtcpet_br* b, const char* kinds, const u8* fp) {
  wired_obuf o = obuf_of(rtcpet_ans, RTCSDP_ANSWER_MAX);
  usz        n;
  int        ok;
  rtcpet_o.ver++;
  n  = rtcpet_offer(b, kinds, fp);
  ok = wired_rtc_reoffer(
      &rtcpet_r, rtcpet_now, (usz)b->peer,
      wired_span_of((const u8*)rtcpet_sdp, n), &o);
  rtcpet_ans[o.len] = 0;
  rtcpet_ans_n      = o.len;
  return ok;
}

static void rtcpet_restart(rtcpet_br* b) {
  b->ufrag[3]++;
  b->pwd[0]++;
  CHECK(rtcpet_reoffer(b, rtcpet_all, dtlsfx_cli_fp));
  rtcpet_learn(b, rtcpet_all);
}

/* The same browser with other sections, taken. */
static void rtcpet_turn(rtcpet_br* b, const char* kinds) {
  CHECK(rtcpet_reoffer(b, kinds, dtlsfx_cli_fp));
  rtcpet_learn(b, kinds);
}

#endif
