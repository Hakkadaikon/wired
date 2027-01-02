#ifndef WEBRTC_RTCSDP_H
#define WEBRTC_RTCSDP_H

#include "app/webrtc/ice/rtcaddr.h"
#include "common/bytes/span/span.h"

/**
 * @file
 * The answering side of a browser's SDP offer (RFC 8866, RFC 3264, RFC 9429),
 * for a server that is an ICE-lite agent and a DTLS server and carries every
 * m= section over one BUNDLE transport (RFC 9143). It takes Opus, VP8 and one
 * data channel association; any other section is answered with port 0.
 *
 * rtcsdp_parse_offer() decides which sections are taken, and
 * rtcsdp_write_answer() writes that decision down. Neither keeps state: what
 * a re-offer may not change (RFC 9429 5.8.3) is the caller's to compare.
 */

/** Most m= sections of one offer; one more refuses it. */
#define RTCSDP_MEDIA_MAX 16
/** Most a=ssrc sources kept per section; later ones are ignored. */
#define RTCSDP_SSRC_MAX 8
/** Longest offer parsed, in bytes (Chrome's is about 7000). */
#define RTCSDP_OFFER_MAX 65536
/** Room for every answer whose cname, tls_id and msid sum up to 1000 bytes. */
#define RTCSDP_ANSWER_MAX 8192
/** Longest a=mid taken: what the one-byte form of the MID header extension
 * carries (RFC 8285 4.2). */
#define RTCSDP_MID_MAX 16
/** Longest list of formats taken in an RTP section, in bytes: each of the 128
 * payload types once, in three digits and a space. */
#define RTCSDP_FMTS_MAX 511

#define RTCSDP_OTHER 0 /**< kind: nothing served here */
#define RTCSDP_AUDIO 1 /**< kind: m=audio */
#define RTCSDP_VIDEO 2 /**< kind: m=video */
#define RTCSDP_DATA 3  /**< kind: m=application over SCTP */

#define RTCSDP_SEND 1u     /**< dir: the writer of the SDP sends */
#define RTCSDP_RECV 2u     /**< dir: the writer of the SDP receives */
#define RTCSDP_SENDRECV 3u /**< dir: both */

#define RTCSDP_FB_NACK 1u /**< fb: generic NACK (RFC 4585 6.2.1) */
#define RTCSDP_FB_PLI 2u  /**< fb: PLI (RFC 4585 6.3.1) */
#define RTCSDP_FB_FIR 4u  /**< fb: FIR (RFC 5104 4.3.1) */
#define RTCSDP_FB_CCFB 8u /**< fb: RFC 8888 congestion control feedback */

/** One m= section of the offer.
 * views: media=caller, proto=caller, fmts=caller, mid=caller, msid=caller,
 * fmtp=caller */
typedef struct {
  wired_span media;   /**< the media type as written */
  wired_span proto;   /**< the profile as written */
  wired_span fmts;    /**< the format list as written */
  wired_span mid;     /**< a=mid, empty when absent */
  wired_span msid;    /**< a=msid value ("stream track"), empty when absent */
  wired_span fmtp;    /**< parameters of a=fmtp for pt, empty when absent */
  u8         kind;    /**< RTCSDP_OTHER .. RTCSDP_DATA */
  u8         ok;      /**< 1 = taken; 0 = answered with port 0 */
  u8         dir;     /**< what the browser wants: RTCSDP_SEND | RTCSDP_RECV */
  u8         pt;      /**< payload type of Opus or VP8 */
  u8         mid_ext; /**< ID of the MID header extension, 0 = none */
  u8         fb;      /**< RTCSDP_FB_* the browser offers for pt */
  u8         rsize;   /**< reduced-size RTCP is agreed (RFC 5506) */
  u8         ssrc_n;  /**< entries used in ssrc */
  u32        ssrc[RTCSDP_SSRC_MAX]; /**< a=ssrc sources in order of appearance
                                     * (RTX sources among them) */
} rtcsdp_media;

/** What an offer says, sections in its order.
 * views: ufrag=caller, pwd=caller, tls_id=caller, timing=caller */
typedef struct {
  wired_span ufrag;     /**< a=ice-ufrag of the BUNDLE transport */
  wired_span pwd;       /**< a=ice-pwd of the BUNDLE transport */
  wired_span tls_id;    /**< a=tls-id, empty when absent */
  wired_span timing;    /**< the value of t= */
  u64        sess_id;   /**< session ID of o= */
  u64        sess_ver;  /**< session version of o= */
  u8         fp[32];    /**< SHA-256 of the browser's certificate */
  u8         mux;       /**< the browser offered a=rtcp-mux */
  u8         mux_only;  /**< the tagged section has a=rtcp-mux-only */
  u8         tag;       /**< index of the answerer-tagged section */
  u8         n;         /**< sections used in m */
  u16        sctp_port; /**< the browser's SCTP port, 0 = no data section */
  u32        max_msg;   /**< longest SCTP message the browser takes; 2^32 - 1
                         * also stands for "any size" */
  rtcsdp_media m[RTCSDP_MEDIA_MAX]; /**< the sections */
} rtcsdp_offer;

/** This side of the answer. The caller's strings are checked to be printable
 * ASCII, so they cannot add lines.
 * views: ufrag=caller, pwd=caller, cname=caller, tls_id=caller, msid=caller */
typedef struct {
  u64        sess_id;  /**< random, top bit ignored (RFC 9429 5.2.1) */
  u64        sess_ver; /**< one more with each changed answer */
  wired_span ufrag;    /**< our a=ice-ufrag */
  wired_span pwd;      /**< our a=ice-pwd */
  wired_span cname;    /**< RTCP CNAME of our sources */
  wired_span tls_id;   /**< ours, 20-255 characters; written only when the
                        * offer had one */
  u8      fp[32];      /**< SHA-256 of our certificate */
  u8      cand_n;      /**< 1 or 2 */
  rtcaddr cand[2];     /**< host candidates, preferred first */
  u8      fb;          /**< RTCSDP_FB_* this side handles; an answer names
                        * those the offer has too */
  u16 sctp_port;       /**< our SCTP port */
  u32 max_msg;         /**< longest SCTP message we take; 0 = any size */
  u32 ssrc[RTCSDP_MEDIA_MAX];        /**< source we send a section with, 0 =
                                      * send nothing there */
  u8 recv[RTCSDP_MEDIA_MAX];         /**< 1 = take what the browser sends in
                                      * this section */
  wired_span msid[RTCSDP_MEDIA_MAX]; /**< "stream" or "stream track" of a
                                      * section we send; empty writes "-", no
                                      * stream */
} rtcsdp_local;

/**
 * Parse an offer. Refused are: a line that is malformed or out of order, more
 * than RTCSDP_MEDIA_MAX sections, a=ice-lite, a=setup other than actpass or
 * active, a transport without ICE credentials or a SHA-256 fingerprint, no
 * BUNDLE group, and an offer none of whose sections can be taken. Unknown
 * attributes are ignored, and so are all candidates and addresses.
 *
 * @param sdp the offer; the views in o point into it
 * @param o receives the offer, only meaningful after 1
 * @return 1 ok, 0 = refused
 */
int rtcsdp_parse_offer(wired_span sdp, rtcsdp_offer* o);

/**
 * The direction of our side of section i: what the offer allows and l wants.
 *
 * @return RTCSDP_SEND | RTCSDP_RECV bits; 0 for a section that is not taken
 *         or carries no media
 */
u8 rtcsdp_dir(const rtcsdp_offer* o, const rtcsdp_local* l, usz i);

/**
 * Write the answer to o.
 *
 * @param o a parsed offer
 * @param l our side
 * @param out receives the SDP, appended; unchanged on 0
 * @return 1 ok, 0 = no room, or l is not usable
 */
int rtcsdp_write_answer(
    const rtcsdp_offer* o, const rtcsdp_local* l, wired_obuf* out);

#endif
