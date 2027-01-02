#ifndef WEBRTC_PEER_RTCPEER_CC_IMPL_H
#define WEBRTC_PEER_RTCPEER_CC_IMPL_H

#include "app/webrtc/peer/rtcpeer.h"
#include "app/webrtc/rtp/rtcp.h"

/* Rate control of a peer; included by rtcpeer_impl.h. State: p->cc. */

/* ---- rtcpeer_cc.c ---- */

/* A new peer: forget the one before. */
void rtcpeer_cc_init(rtcpeer* p);

/* Sections that send under a new SSRC start over. What is known of the path
 * stays. */
void rtcpeer_cc_take(rtcpeer* p);

/* DTLS is up: RTP may go out. */
void rtcpeer_cc_up(rtcpeer* p);

/* The browser is at another address: nothing is known of that path. */
void rtcpeer_cc_moved(rtcpeer* p);

/* Send what waits, and look at the timers. */
void rtcpeer_cc_tick(rtcpeer* p);

/* Bit/s allowed now, with the limit for all sections (b=CT). */
u32 rtcpeer_cc_bps(const rtcpeer* p);

/* The class of section m. */
usz rtcpeer_cc_kind(const rtcpeer* p, usz m);

/* ---- rtcpeer_cc_admit.c ---- */

/* 1 = a payload may be sent on section m, 0 = not, and for video nothing up
 * to the next key frame either. */
int rtcpeer_cc_admit(rtcpeer* p, usz m, wired_span payload);

/* A key frame on m would be taken. */
int rtcpeer_cc_takes_key(const rtcpeer* p, usz m);

/* The counters of section m. */
static inline wired_rtc_tally* rtcpeer_cc_tally(rtcpeer* p, usz m) {
  return &p->last.tally[rtcpeer_cc_kind(p, m)];
}

/* ---- rtcpeer_cc_cap.c ---- */

/* Most bit/s the offer allows on a section (b=TIAS, b=AS: RFC 3264 6.1, RFC
 * 8834 7.1; maxaveragebitrate: RFC 7587 7.1), RTCSDP_BW_NONE = no limit. */
u32 rtcpeer_cc_max(const rtcpeer_line* l);

/* Section m is below that; charge adds a packet, and returns 1. */
int rtcpeer_cc_below(rtcpeer* p, usz m);
int rtcpeer_cc_charge(rtcpeer* p, usz m, wired_span payload);

/* Another frame stays below max-fr; it is counted. */
int rtcpeer_cc_frames(rtcpeer* p, usz m);

/* A key frame is no larger than max-fs macroblocks (RFC 7741 6.1). */
int rtcpeer_cc_fits(const rtcpeer_line* l, const vp8pl_info* f);

/* ---- rtcpeer_cc_admit.c ---- */

/* Section m waits for a key frame. */
int rtcpeer_cc_cut(const rtcpeer* p, usz m);

/* A packet may be sent on m again. */
int rtcpeer_cc_room(const rtcpeer* p, usz m);

/* ---- rtcpeer_cc_budget.c ---- */

/* The rate starts: a burst may go out. */
void rtcpeer_cc_start(rtcpeer* p);

/* wired_rtc_tick runs: how often does it? */
void rtcpeer_cc_ticked(rtcpeer* p);

/* Time went on. */
void rtcpeer_cc_fill(rtcpeer* p);

/* Octets went out. */
void rtcpeer_cc_pay(rtcpeer* p, usz octets);

/* Feedback that names n more packets may be read: 0 when that which was read
 * in this RTCPEER_CC_READ_MS named most or more. */
int rtcpeer_cc_may_read(const rtcpeer* p, rtcpeer_cc_read* r, u32 n, u32 most);

/* ---- rtcpeer_cc_q.c ---- */

/* Packet seq with pay octets of payload goes out on m, when its turn comes;
 * o has room for SRTP. Returns 0 when it could not be protected. */
int rtcpeer_cc_out(rtcpeer* p, usz m, u16 seq, wired_obuf* o, usz pay);

/* Protect a packet under its number. In rtcpeer_tx.c. */
int rtcpeer_seal(rtcpeer* p, wired_obuf* o);

/* ---- rtcpeer_cc_leave.c ---- */

/* Packet seq with pay octets of payload leaves for the first time, protected
 * now; o has room for SRTP. Returns 0 when it could not be, and it stays. */
int rtcpeer_cc_seal(rtcpeer* p, usz m, u16 seq, wired_obuf* o, usz pay);

/* It goes out again, at once. */
void rtcpeer_cc_again(rtcpeer* p, usz m, u16 seq, wired_span pkt);

/* A number was left out. */
void rtcpeer_cc_skipped(rtcpeer* p, usz m);

/* ---- rtcpeer_cc_q.c ---- */

/* Time went on: drop what waits for nothing, and send as much of the rest as
 * the rate allows. */
void rtcpeer_cc_drain(rtcpeer* p);

/* ms until all that waits now is sent. */
u32 rtcpeer_cc_wait(const rtcpeer* p);

/* Packets and payload octets that were numbered and wait: an SR says what
 * was sent. */
void rtcpeer_cc_unsent(const rtcpeer* p, usz m, rtcp_sr* sr);

/* ---- rtcpeer_cc_rr.c ---- */

/* A report block about section m, after rtptx_on_rb; timed: that took a round
 * trip from it. */
void rtcpeer_cc_on_rb(rtcpeer* p, usz m, const rtcp_rb* rb, int timed);

/* An SR or RR came, its blocks are read. */
void rtcpeer_cc_on_report(rtcpeer* p);

/* A checked RTCP packet came. */
void rtcpeer_cc_heard(rtcpeer* p);

/* ---- rtcpeer_cc_fb.c ---- */

/* A report on n packets may be read. At RCRATE_MAX some 200 leave in the time
 * that RTCP_TCC_MAX are read in, and a browser reports each once or twice. */
static inline int rtcpeer_cc_may_report(rtcpeer* p, usz n) {
  return rtcpeer_cc_may_read(p, &p->cc.fb_read, (u32)n, RTCP_TCC_MAX);
}

/* When a packet came. */
typedef struct {
  u8  known; /* at is set */
  i64 at;    /* 1/1024 s on any clock of the browser */
} rtcpeer_cc_when;

/* The entry of a packet no report has settled yet, 0 = none. */
rcsent_ent* rtcpeer_cc_open(rcsent* log, u16 seq);

/* It came, or is missing so far. */
void rtcpeer_cc_arrived(rtcpeer* p, rcsent_ent* e, const rtcpeer_cc_when* w);
void rtcpeer_cc_missed(rcsent_ent* e);

/* RFC 8888 feedback, if k is that. */
void rtcpeer_cc_on_ccfb(rtcpeer* p, const rtcp_pkt* k);

/* ---- rtcpeer_cc_tcc.c ---- */

/* Write the element with the next transport-wide number for a packet of m: 3
 * octets, or 0 when that is not agreed. */
usz rtcpeer_cc_tcc_put(rtcpeer* p, usz m, u8* b);

/* The number a packet has under extension ext. */
int rtcpeer_cc_tcc_of(const rtp_hdr* h, u8 ext, u16* seq);

/* A packet of section m leaves. */
void rtcpeer_cc_tcc_sent(rtcpeer* p, usz m, wired_span pkt);

/* Transport-wide feedback, if k is that. */
void rtcpeer_cc_on_tcc(rtcpeer* p, const rtcp_pkt* k);

/* ---- rtcpeer_cc_est.c ---- */

/* Any transport or payload feedback. */
void rtcpeer_cc_on_rtcp(rtcpeer* p, const rtcp_pkt* k);

/* A section has one of RTCSDP_FB_* of fb. */
int rtcpeer_cc_agreed(const rtcpeer* p, u8 fb);

/* All packets of a report were looked at. */
void rtcpeer_cc_reported(rtcpeer* p);

/* ---- rtcpeer_cc_bw.c ---- */

/* The RTCP timer starts, when DTLS is up. */
void rtcpeer_rtcp_up(rtcpeer* p);

/* It takes the bandwidth and trr-int of the last offer. */
void rtcpeer_rtcp_lines(rtcpeer* p);

/* ---- rtcpeer_cc_sdes.c ---- */

/* An SDES names the section of ssrc (RFC 9143 9.2). */
void rtcpeer_named(rtcpeer* p, u32 ssrc, wired_span mid);

/* ---- rtcpeer_member.c ---- */

/* x takes part in the session: it is not gone, and did not say BYE. */
int rtcpeer_is_member(const rtcpeer_rx* x);

/* The browser says that ssrc leaves. */
void rtcpeer_said_bye(rtcpeer* p, u32 ssrc);

/* ---- rtcpeer_cc_gen.c ---- */

/* An authentic RTP packet of stream x came. */
void rtcpeer_cc_got(rtcpeer* p, const rtcpeer_rx* x, const rtp_hdr* h);

/* Packets come on stream i, in a section that agreed on feedback fb. */
static inline int rtcpeer_cc_has(const rtcpeer* p, usz i, u8 fb) {
  const rtcpeer_rx* x = &p->g.rx[i];
  return x->used && (p->g.line[x->line].fb & fb);
}

/* A report on arrivals, or a limit, waits to be sent. */
int rtcpeer_cc_fb_due(const rtcpeer* p);

/* Append as much of it as fits. */
void rtcpeer_cc_fb_put(rtcpeer* p, wired_obuf* out);

/* ---- rtcpeer_cc_limit.c ---- */

/* A limit waits to be told (again). */
int  rtcpeer_cc_limit_due(const rtcpeer* p);
void rtcpeer_cc_limit_put(rtcpeer* p, wired_obuf* out);

/* Another offer was taken: limits end with what they were for. */
void rtcpeer_cc_limit_follow(rtcpeer* p);

/* A packet of section m leaves: a report on it is to be expected, or never
 * comes. In rtcpeer_cc_est.c. */
void rtcpeer_cc_expect(rtcpeer* p, usz m, u32 octets);

/* ---- rtcpeer_cc_brk.c ---- */

/* A report block on section m that says max_seq: the media timeout. */
void rtcpeer_cc_media(rtcpeer* p, usz m, u32 max_seq);

/* An interval of ms closes: the congestion breaker of class k. */
void rtcpeer_cc_congested(rtcpeer* p, usz k, u32 ms);

/* The RTCP timeout. */
void rtcpeer_cc_breakers(rtcpeer* p);

/* ---- rtcpeer_cc_cut.c ---- */

/* Video that would wait longer than this is left out: what a viewer still
 * takes for live. Until then a key frame several times the size of the other
 * frames gets through. */
#define RTCPEER_CC_LATE_MS 1000

/* A breaker stops section m. */
int rtcpeer_cc_stopped(const rtcpeer* p, usz m);

/* Leave out all up to the next key frame. Returns 0. */
int rtcpeer_cc_do_cut(rtcpeer* p, usz m);

/* Drop what waits on m, and leave out all up to the next key frame. */
void rtcpeer_cc_shed_one(rtcpeer* p, usz m);

/* Drop video that waits and may not go out, or only much too late. */
void rtcpeer_cc_shed(rtcpeer* p);

/* A key frame of section m is accepted. */
void rtcpeer_cc_uncut(rtcpeer* p, usz m);

#endif
