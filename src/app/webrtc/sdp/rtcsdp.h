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
/** Longest texts of the caller's in an answer that always fits, in bytes:
 * tls_id once, and ufrag, pwd, cname and msid (1 when empty) each time a
 * section has them. */
#define RTCSDP_ANSWER_TEXTS 1024
/** An answer without any section, in bytes, with IPv6 addresses and the
 * largest numbers: 116 for v=, o=, s= and t=; 215 for the lines of a=group
 * without their mids, a=ice-lite, a=ice-options and a=fingerprint; 359 for
 * what the tagged section has more than others. */
#define RTCSDP_ANSWER_HEAD 690
/** One section more: its lines (590) for Opus with every feedback message but
 * RFC 8888, both header extensions and both limits, and its mid in the BUNDLE
 * group and in each lip sync group (5 x 17). */
#define RTCSDP_ANSWER_SECTION 675
/** Room for every answer, unless the offer fills sections that are rejected,
 * or t=, with overlong words, which the answer repeats. 12514. */
#define RTCSDP_ANSWER_MAX                                          \
  (RTCSDP_ANSWER_HEAD + RTCSDP_MEDIA_MAX * RTCSDP_ANSWER_SECTION + \
   RTCSDP_ANSWER_TEXTS)
/** Longest a=mid taken: what the one-byte form of the MID header extension
 * carries (RFC 8285 4.2). */
#define RTCSDP_MID_MAX 16
/** Longest list of formats taken in an RTP section, in bytes: each of the 128
 * payload types once, in three digits and a space. */
#define RTCSDP_FMTS_MAX 511
/** Most lip sync groups (a=group:LS) kept; later ones are ignored. */
#define RTCSDP_LS_MAX 4
/** A bandwidth the offer does not name; 0 is a limit like any other. */
#define RTCSDP_BW_NONE 0xffffffffu

#define RTCSDP_OTHER 0 /**< kind: nothing served here */
#define RTCSDP_AUDIO 1 /**< kind: m=audio */
#define RTCSDP_VIDEO 2 /**< kind: m=video */
#define RTCSDP_DATA 3  /**< kind: m=application over SCTP */

#define RTCSDP_SEND 1u     /**< dir: the writer of the SDP sends */
#define RTCSDP_RECV 2u     /**< dir: the writer of the SDP receives */
#define RTCSDP_SENDRECV 3u /**< dir: both */

#define RTCSDP_FB_NACK 1u  /**< fb: generic NACK (RFC 4585 6.2.1) */
#define RTCSDP_FB_PLI 2u   /**< fb: PLI (RFC 4585 6.3.1) */
#define RTCSDP_FB_FIR 4u   /**< fb: FIR (RFC 5104 4.3.1) */
#define RTCSDP_FB_CCFB 8u  /**< fb: RFC 8888 congestion control feedback */
#define RTCSDP_FB_REMB 16u /**< fb: goog-remb, a receiver's estimate */
#define RTCSDP_FB_TCC 32u  /**< fb: transport-cc, arrival times by tcc_ext */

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
  u8         tcc_ext; /**< ID of the transport-wide sequence number extension
                       * (draft-holmer-rmcat-transport-wide-cc-extensions-01
                       * 2), not 0 exactly when fb has RTCSDP_FB_TCC */
  u8  fb;             /**< RTCSDP_FB_* the browser offers for pt */
  u8  rsize;          /**< reduced-size RTCP is agreed (RFC 5506) */
  u8  ssrc_n;         /**< entries used in ssrc */
  u32 ssrc[RTCSDP_SSRC_MAX]; /**< a=ssrc sources in order of appearance
                              * (RTX sources among them) */
  u32 max_bps;     /**< most RTP to send there, in bit/s: b=TIAS, else what
                    * RFC 9429 5.10 makes of b=AS; RTCSDP_BW_NONE = no limit */
  u32 rs_bps;      /**< b=RS in bit/s, the section's or the session's (RFC
                    * 3556 2); RTCSDP_BW_NONE = not named */
  u32 rr_bps;      /**< b=RR, likewise */
  u32 trr_ms;      /**< trr-int of a=rtcp-fb for pt (RFC 4585 4.2), 0 = none */
  u32 opus_bps;    /**< maxaveragebitrate (RFC 7587 6.1), 0 = none or
                    * out of the range */
  u32 opus_hz;     /**< maxplaybackrate, 0 = not named */
  u32 max_fs;      /**< max-fs in macroblocks (RFC 7741 6.1), 0 = not named */
  u16 max_fr;      /**< max-fr in frames per second, 0 = not named */
  u16 ptime;       /**< a=ptime in ms, 0 = not named */
  u8  opus_stereo; /**< stereo=1: the browser prefers stereo */
} rtcsdp_media;

/** What an offer says, sections in its order.
 * views: ufrag=caller, pwd=caller, tls_id=caller, timing=caller,
 * ice_options=caller, ls=caller */
typedef struct {
  wired_span ufrag;             /**< a=ice-ufrag of the BUNDLE transport */
  wired_span pwd;               /**< a=ice-pwd of the BUNDLE transport */
  wired_span tls_id;            /**< a=tls-id, empty when absent */
  wired_span timing;            /**< the value of t= */
  wired_span ice_options;       /**< a=ice-options of the BUNDLE transport */
  wired_span ls[RTCSDP_LS_MAX]; /**< the mids of each a=group:LS */
  u64        sess_id;           /**< session ID of o= */
  u64        sess_ver;          /**< session version of o= */
  u8         fp[32];            /**< SHA-256 of the browser's certificate */
  u8         mux;               /**< the browser offered a=rtcp-mux */
  u8         mux_only;          /**< the tagged section has a=rtcp-mux-only */
  u8         tag;               /**< index of the answerer-tagged section */
  u8         tag_moved;         /**< it is not the group's first one: that
                                 * could not be taken */
  u8  n;                        /**< sections used in m */
  u8  ls_n;                     /**< entries used in ls */
  u16 sctp_port;  /**< the browser's SCTP port, 0 = no data section */
  u32 max_msg;    /**< longest SCTP message the browser takes; 2^32 - 1
                   * also stands for "any size" */
  u32 ice_pacing; /**< a=ice-pacing in ms; 50 when absent (RFC 8839
                   * 5.5) */
  u32 ct_bps;     /**< b=CT of the session in bit/s: all sections
                   * together; RTCSDP_BW_NONE = no limit */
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
  u8      cand_def;    /**< which one m= and c= name (RFC 8839 4.2.1.2): the
                        * nominated one, 0 before that */
  u8 fb;               /**< RTCSDP_FB_* this side handles; an answer names
                        * those the offer has too */
  u16 sctp_port;       /**< our SCTP port */
  u32 max_msg;         /**< longest SCTP message we take; 0 = any size */
  u32 ssrc[RTCSDP_MEDIA_MAX];        /**< source we send a section with, 0 =
                                      * send nothing there */
  u8 recv[RTCSDP_MEDIA_MAX];         /**< 1 = take what the browser sends in
                                      * this section */
  u32 recv_bps[RTCSDP_MEDIA_MAX];    /**< most RTP wanted in a section that
                                      * is received, in bit/s (b=TIAS and
                                      * b=AS), 0 = write no limit */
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
 * The feedback both sides use on a section.
 *
 * @param m a section of the offer
 * @param fb RTCSDP_FB_* this side can do
 * @return RTCSDP_FB_*: what both have, and of several kinds of congestion
 *         feedback RTCSDP_FB_CCFB alone (RFC 8888 6)
 */
u8 rtcsdp_fb_agreed(const rtcsdp_media* m, u8 fb);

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
