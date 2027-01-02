#ifndef WEBRTC_PEER_RTCPEER_IMPL_H
#define WEBRTC_PEER_RTCPEER_IMPL_H

#include "app/webrtc/peer/rtcpeer_cc_impl.h"
#include "app/webrtc/peer/wired_rtc.h"
#include "app/webrtc/rtp/rtcp.h"

/* Shared by the files of src/app/webrtc/peer/ only.
 *
 * Every call about a peer runs between rtcpeer_begin and rtcpeer_end. Begin
 * looks at the deadlines first, so a peer whose consent or setup time is
 * over does nothing but end. The peer ends in rtcpeer_end of the outermost
 * call: no callback ever sees it taken apart. */

/* Ours; browsers use the same (RFC 8831 has no default). A new association
 * on the same connection takes the next one, and the one after that this one
 * again (RFC 8841 10.3). */
#define RTCPEER_SCTP_PORT 5000

/* Feedback we send or react to, which is what answers announce. */
#define RTCPEER_FB                                                   \
  (RTCSDP_FB_NACK | RTCSDP_FB_PLI | RTCSDP_FB_FIR | RTCSDP_FB_CCFB | \
   RTCSDP_FB_REMB | RTCSDP_FB_TCC)

/* ---- sections ---- */

static inline int rtcpeer_sends(const rtcpeer_line* l) {
  return (l->dir & RTCSDP_SEND) != 0;
}

static inline int rtcpeer_receives(const rtcpeer_line* l) {
  return (l->dir & RTCSDP_RECV) != 0;
}

static inline int rtcpeer_is_media(const rtcpeer_line* l) {
  return (l->kind == RTCSDP_AUDIO) | (l->kind == RTCSDP_VIDEO);
}

/* Audio streams come first in the table. */
static inline int rtcpeer_is_video(const rtcpeer* p, const rtcpeer_rx* x) {
  return x - p->g.rx >= RTCPEER_AUDIO_IN;
}

/* ---- rtcpeer.c ---- */

/* 1 when the peer may go on; rtcpeer_end must follow either way. */
int rtcpeer_begin(rtcpeer* p);

/* The last thing done with p: it may hold another peer afterwards. */
void rtcpeer_end(rtcpeer* p);

/* The running peer of a handle, 0 = none. */
rtcpeer* rtcpeer_of(wired_rtc* r, usz peer);

/* Its handle. */
usz rtcpeer_id(const rtcpeer* p);

/* One datagram of class what to the selected address, if the peer consents. */
void rtcpeer_emit(rtcpeer* p, u8 what, wired_span dg);

/* One datagram to any address ICE allows. */
void rtcpeer_put(rtcpeer* p, const rtcaddr* to, u8 what, wired_span dg);

/* ---- rtcpeer_qos.c ---- */

/* What a datagram carries. */
enum {
  RTCPEER_Q_AUDIO,
  RTCPEER_Q_VIDEO,
  RTCPEER_Q_DATA, /* DTLS: every SCTP packet alike (RFC 8837 5) */
  RTCPEER_Q_CTL   /* STUN and RTCP: as the first of these the peer has */
};

/* The class of the RTP of section m. */
u8 rtcpeer_q_of(const rtcpeer* p, usz m);

/* Its DSCP. */
u8 rtcpeer_dscp(const rtcpeer* p, u8 what);

/* ---- rtcpeer_keep.c ---- */

/* Hold the NAT binding when nothing else was sent for long. */
void rtcpeer_keepalive(rtcpeer* p);

/* ---- rtcpeer_end.c ---- */

/* Say goodbye, wipe, free the slot and report it. */
void rtcpeer_finish(rtcpeer* p);

/* Forget a generation that was never reported. */
void rtcpeer_forget(rtcpeer* p);

/* ---- rtcpeer_line.c ---- */

/* The sections of o as the peer would keep them. Those it receives on now
 * keep their buffers. */
void rtcpeer_lines(const rtcpeer* p, const rtcsdp_offer* o, rtcpeer_line* line);

/* Note what the payload types of the sections stand for. */
void rtcpeer_pt_note(rtcpeer* p);

/* ---- rtcpeer_cfg.c ---- */

/* c and a table of n peers can be used. */
int rtcpeer_cfg_ok(const wired_rtc_cfg* c, usz n);

/* ---- rtcpeer_change.c ---- */

/* Both are the same section: a=mid is the same. */
int rtcpeer_same_mid(const rtcpeer_line* a, const rtcpeer_line* b);

/* o may follow the offers taken so far: what it changes can be changed. */
int rtcpeer_follows(
    const rtcpeer* p, const rtcsdp_offer* o, const rtcpeer_line* line);

/* ---- rtcpeer_reoffer.c ---- */

/* Bring streams and association in line with the last offer. Not from a
 * callback: it takes apart what may be at work below one. */
void rtcpeer_settle(rtcpeer* p);

/* ---- rtcpeer_offer.c ---- */

/* Take over all of o but its ICE credentials. */
void rtcpeer_take_offer(rtcpeer* p, const rtcsdp_offer* o);

/* Move the clock and end the peers whose time is over. */
void rtcpeer_sweep(wired_rtc* r, u64 now_ms);

/* ---- rtcpeer_answer.c ---- */

/* Write the answer to o. */
int rtcpeer_answer(const rtcpeer* p, const rtcsdp_offer* o, wired_obuf* out);

/* ---- rtcpeer_media.c ---- */

/* Give the sections that send an SSRC, if they have none. 0 = there is none
 * to be had. */
int rtcpeer_tx_all(rtcpeer* p);

/* ssrc is 0, was ours at any time, or is one of the browser. */
int rtcpeer_ssrc_used(const rtcpeer* p, u32 ssrc);

/* A random SSRC that is not used. 0 = no random numbers, or SRTP_SSRC_MAX
 * were taken: the key is used up for new ones. */
int rtcpeer_draw_ssrc(rtcpeer* p, u32* out);

/* Section i starts to send, if it does. 0 = no SSRC. */
int rtcpeer_tx_init(rtcpeer* p, usz i);

/* Share the memory for packets kept for NACKs. */
void rtcpeer_hist_split(rtcpeer* p);

/* ---- rtcpeer_rxset.c ---- */

/* A buffer for each section that is received, none for the others. */
void rtcpeer_rx_settle(rtcpeer* p);

/* x still goes to the application. */
int rtcpeer_hears(const rtcpeer* p, const rtcpeer_rx* x);

/* ---- rtcpeer_clash.c ---- */

/* The browser sends as ssrc: when that is ours, we take another one. */
void rtcpeer_clash(rtcpeer* p, u32 ssrc);

/* ---- rtcpeer_member.c ---- */

/* An authentic RTP or RTCP packet from ssrc came. */
void rtcpeer_heard_from(rtcpeer* p, u32 ssrc);

/* Time out members and senders, and tell the RTCP timer. */
void rtcpeer_members(rtcpeer* p);

/* ---- rtcpeer_ice.c ---- */

/* A STUN datagram of any peer. */
void rtcpeer_on_stun(wired_rtc* r, const rtcaddr* from, wired_span dg);

/* Send the path check that is due. */
void rtcpeer_probe(rtcpeer* p);

/* to is the selected address. */
int rtcpeer_selects(const rtcpeer* p, const rtcaddr* to);

/* from is the selected address or a live pending one. */
int rtcpeer_at(const rtcpeer* p, const rtcaddr* from);

/* An authentic datagram came from `from`. */
void rtcpeer_spoke(rtcpeer* p, const rtcaddr* from);

/* ---- rtcpeer_dtls.c ---- */

void rtcpeer_dtls_init(rtcpeer* p);

/* What ICE knows of the path, for the association. */
void rtcpeer_dtls_path(rtcpeer* p);

/* One datagram; 1 when it held a new authentic record. */
int rtcpeer_on_dtls(rtcpeer* p, wired_mspan dg);

/* Timers of the handshake, and a new start after a failed one. */
void rtcpeer_dtls_tick(rtcpeer* p);

/* One application record. */
void rtcpeer_dtls_send(rtcpeer* p, wired_span app);

/* Tell the browser that the connection ends. */
void rtcpeer_dtls_bye(rtcpeer* p);

/* ---- rtcpeer_hello.c ---- */

/* Start the handshake over, unless that happened too often lately. */
int rtcpeer_arm(rtcpeer* p);

/* A datagram before the peer is up. 0 = drop it. */
int rtcpeer_dtls_welcome(rtcpeer* p, wired_span dg);

/* ---- rtcpeer_data.c ---- */

/* An offer names port for the browser's side, 0 = no data section. */
void rtcpeer_data_want(rtcpeer* p, u16 port);
/* The running association is the one the last offer names. */
int rtcpeer_data_stays(const rtcpeer* p);
/* Start, end or replace the association as the last offer wants it. */
void rtcpeer_data_settle(rtcpeer* p);
/* DTLS is up. */
void rtcpeer_data_up(rtcpeer* p);
void rtcpeer_data_in(rtcpeer* p, wired_span pkt);
void rtcpeer_data_tick(rtcpeer* p);
void rtcpeer_data_bye(rtcpeer* p);
/* The network path is another one. */
void rtcpeer_data_moved(rtcpeer* p);

/* ---- rtcpeer_tx.c ---- */

/* Protect the RTCP compound in b (len octets, with room for the trailer)
 * and send it. */
void rtcpeer_send_rtcp(rtcpeer* p, wired_obuf* b);

/* Send packet seq of section m again, if it is kept. */
void rtcpeer_again(rtcpeer* p, usz m, u16 seq);

/* ---- rtcpeer_rx.c ---- */

/* SRTP or SRTCP; 1 when it was authentic and new. */
int rtcpeer_on_srtp(rtcpeer* p, wired_mspan dg);

/* Hand on packets whose predecessors are given up. */
void rtcpeer_rx_tick(rtcpeer* p);

/* ---- rtcpeer_route.c ---- */

/* The stream an authentic packet belongs to, 0 = none. */
rtcpeer_rx* rtcpeer_route(rtcpeer* p, const rtp_hdr* h);

/* ---- rtcpeer_bind.c ---- */

/* The stream of a section the peer sends on, 0 = none. */
rtcpeer_rx* rtcpeer_rx_of(rtcpeer* p, usz line);

/* The live stream with this SSRC, 0 = none. */
rtcpeer_rx* rtcpeer_rx_ssrc(rtcpeer* p, u32 ssrc);

/* The stream that has or last had this SSRC, 0 = none. */
rtcpeer_rx* rtcpeer_rx_known(rtcpeer* p, u32 ssrc);

/* x receives ssrc, from now on if need be. named: a MID says so. */
int rtcpeer_bound(rtcpeer* p, rtcpeer_rx* x, u32 ssrc, int named);

/* ---- rtcpeer_rtcpin.c ---- */

/* An authentic compound packet. */
void rtcpeer_on_rtcp(rtcpeer* p, wired_span pkt);

/* The section that sends ssrc, line_n = none. */
usz rtcpeer_tx_of(const rtcpeer* p, u32 ssrc);

/* ---- rtcpeer_key.c ---- */

/* Section m needs to send a key frame, if it is video. */
void rtcpeer_key_want(rtcpeer* p, usz m);

/* Key frame requests that waited for their turn. */
void rtcpeer_key_tick(rtcpeer* p);

/* Feedback that asks for one. */
void rtcpeer_on_pli(rtcpeer* p, const rtcp_fb* fb);
void rtcpeer_on_fir(rtcpeer* p, const rtcp_fb* fb);

/* ---- rtcpeer_rep.c ---- */

/* SRs in one packet: nine sections are what a room of four sends each
 * member, and 9 * (28 + 48) octets of SR and SDES, four report blocks and
 * the feedback fit WIRED_RTC_MTU. More sections take turns. */
#define RTCPEER_SRS 9

/* A compound packet being written. */
typedef struct {
  rtcpeer*   p;
  wired_obuf o;
  rtcp_rb    rb[RTCPEER_IN]; /* not yet written */
  usz        rb_n;
  u32        srs; /* sections with an SR, one bit each */
  int        sr_n;
  u32        left; /* rtcpeer_rep_left: the source that goes */
} rtcpeer_rep;

/* A full report. */
void rtcpeer_rep_regular(rtcpeer_rep* c);

/* Feedback alone, or behind an empty report. */
void rtcpeer_rep_feedback(rtcpeer_rep* c);

/* RR, SDES and BYE. */
void rtcpeer_rep_bye(rtcpeer_rep* c);

/* The same for c->left only. */
void rtcpeer_rep_left(rtcpeer_rep* c);

/* ---- rtcpeer_rtcpout.c ---- */

/* Reports and feedback that are due. */
void rtcpeer_rtcp_tick(rtcpeer* p);

/* BYE for all our sources. */
void rtcpeer_rtcp_bye(rtcpeer* p);

/* BYE for one of them. */
void rtcpeer_rtcp_left(rtcpeer* p, u32 ssrc);

/* ---- rtcpeer_fb.c ---- */

/* A NACK or PLI waits to be sent. */
int rtcpeer_fb_due(const rtcpeer* p);

/* Append them. */
void rtcpeer_fb_put(rtcpeer* p, wired_obuf* out);

#endif
