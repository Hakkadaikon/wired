#ifndef WEBRTC_PEER_RTCPEER_H
#define WEBRTC_PEER_RTCPEER_H

#include "app/webrtc/dcep/rtcdc.h"
#include "app/webrtc/ice/icelite.h"
#include "app/webrtc/peer/rtcpeer_cc.h"
#include "app/webrtc/rtp/rtcptm.h"
#include "app/webrtc/rtp/rtpjb.h"
#include "app/webrtc/rtp/rtpnack.h"
#include "app/webrtc/rtp/rtprx.h"
#include "app/webrtc/rtp/rtptx.h"
#include "app/webrtc/rtp/vp8pl.h"
#include "app/webrtc/sdp/rtcsdp.h"
#include "app/webrtc/srtp/srtp.h"
#include "common/bytes/util/tokbucket.h"
#include "tls/dtls/dtls.h"

/**
 * @file
 * The memory of one WebRTC peer. Opaque: wired_rtc.h has the calls. A slot
 * takes about 3.5 MB, most of it media waiting for lost packets.
 */

/** Audio sections of one offer the peer may send on. */
#define RTCPEER_AUDIO_IN 2
/** Video sections it may send on: a camera and a screen. */
#define RTCPEER_VIDEO_IN 2
/** Both. */
#define RTCPEER_IN (RTCPEER_AUDIO_IN + RTCPEER_VIDEO_IN)

/** Waiting audio packets: 320 ms of 20 ms Opus. */
#define RTCPEER_AUDIO_SLOTS 16
/** Longest wait for a missing audio packet: one that is only out of order
 * comes within a frame; audio is not asked for again. */
#define RTCPEER_AUDIO_HOLD_MS 20
/** Waiting video packets: 0.9 s at 2.5 Mbit/s and 1100 octets, or a key
 * frame of 280 KB. */
#define RTCPEER_VIDEO_SLOTS 256
/** Longest wait for a missing video packet: two requests over a 150 ms round
 * trip. */
#define RTCPEER_VIDEO_HOLD_MS 400
/** Largest VP8 frame taken, what RTCPEER_VIDEO_SLOTS packets hold. */
#define RTCPEER_FRAME_MAX 262144
/** Sent video packets kept for NACKs, shared by all video sections: with
 * six, 128 each, 0.45 s at 2.5 Mbit/s. */
#define RTCPEER_HIST 1024
/** Most of them for one section. */
#define RTCPEER_HIST_MAX 512

/** Our RTCP CNAME: 16 random hex digits (RFC 7022 4.2 wants a name that
 * cannot be told from another session's). */
#define RTCPEER_CNAME 16
/** Our a=tls-id: 32 hex digits (RFC 8842 4: 120 random bits). */
#define RTCPEER_TLS_ID 32

/** One m= section, copied from the offer. */
typedef struct {
  u8 kind;    /**< RTCSDP_AUDIO .. RTCSDP_DATA, RTCSDP_OTHER: refused */
  u8 pt;      /**< payload type */
  u8 dir;     /**< ours: RTCSDP_SEND | RTCSDP_RECV */
  u8 fb;      /**< RTCSDP_FB_* agreed */
  u8 mid_ext; /**< ID of the MID header extension, 0 = none */
  u8 tcc_ext; /**< ID of the transport-wide sequence number, not 0 exactly
               * when fb has RTCSDP_FB_TCC */
  u8  mid_n;  /**< octets of mid */
  u8  ssrc_n; /**< entries of ssrc */
  u8  mid[RTCSDP_MID_MAX];   /**< a=mid */
  u32 ssrc[RTCSDP_SSRC_MAX]; /**< a=ssrc of the offer */
  u32 max_bps;     /**< as rtcsdp_media has it, like all that follow */
  u32 rs_bps;      /**< b=RS */
  u32 rr_bps;      /**< b=RR */
  u32 trr_ms;      /**< trr-int */
  u32 opus_bps;    /**< maxaveragebitrate */
  u32 opus_hz;     /**< maxplaybackrate */
  u32 max_fs;      /**< max-fs */
  u16 max_fr;      /**< max-fr */
  u16 ptime;       /**< a=ptime */
  u8  opus_stereo; /**< stereo */
} rtcpeer_line;

/** What a section sends. */
typedef struct {
  rtptx      rtp;       /**< SSRC, numbers and counters */
  rtptx_hist hist;      /**< n = 0: nothing is sent again */
  u16        skips;     /**< numbers left out since the last packet */
  u8         named;     /**< the peer reported on it: it knows the SSRC */
  u16        fir;       /**< last FIR command, plus 1 */
  u8         key_due;   /**< on_keyreq waits for its turn */
  u64        key_ms;    /**< not before this */
  u64        key_at_ms; /**< a key frame was last asked for, or sent */
} rtcpeer_tx;

/** A stream the peer sends. */
typedef struct {
  u8       used;     /**< line is taken */
  u8       line;     /**< its m= section */
  u8       known;    /**< rtp.ssrc is set */
  u8       live;     /**< and it has not timed out */
  u8       replaced; /**< gone is set */
  u8       ask;      /**< the application wants a key frame */
  u32      gone;     /**< the SSRC before this one */
  u64      heard_ms; /**< last RTP packet */
  u64      alive_ms; /**< last RTP or RTCP packet */
  u64      pli_ms;   /**< no PLI before this */
  u64      bye_ms;   /**< it said BYE then, 0 = it did not */
  rtprx    rtp;      /**< SSRC and reception statistics */
  rtpjb    jb;       /**< puts packets in order */
  rtpnack  nack;     /**< video */
  vp8pl_rx vp8;      /**< video */
} rtcpeer_rx;

/** What belongs to one generation of a slot; wiped when it ends. */
typedef struct {
  u8  up;        /**< DTLS is done: on_up was reported */
  u8  ending;    /**< to be closed when the running call ends */
  u8  hello_any; /**< hello is set */
  u8  rsize;     /**< all sections agree on reduced-size RTCP */
  u8  sr_at;     /**< section the next SR starts with */
  u8  said;      /**< any RTP or RTCP was sent */
  u8  has_data;  /**< dc holds an association, or will once up */
  u8  chan_ok;   /**< chan is open */
  u64 end_ms;    /**< setup is given up */

  icelite   ice;     /**< STUN and the address */
  tokbucket errs;    /**< STUN error replies */
  u64       sent_ms; /**< last datagram to the selected address */
  /** The browser was there: WIRED_RTC_SILENT_MS counts from here. */
  u64 there_ms;

  dtls      dtls;        /**< the one association */
  u8        peer_fp[32]; /**< SHA-256 fingerprint of the offer */
  u8        tls_id[32];  /**< SHA-256 of the offer's a=tls-id */
  tokbucket hellos;      /**< datagrams that may hold a ClientHello */
  u8        hello[32];   /**< random of the ClientHello being answered */
  tokbucket arms;        /**< handshakes started over */

  u64 sess_id;     /**< o= of our answers */
  u64 sess_ver;    /**< its version, one more for each new offer */
  u64 offer_id;    /**< o= of the browser's offers */
  u64 offer_ver;   /**< and its version in the last one taken */
  u8  ice_opt[32]; /**< SHA-256 of its a=ice-options */
  u32 ice_pacing;  /**< its a=ice-pacing */
  u8  names[RTCPEER_CNAME + RTCPEER_TLS_ID]; /**< both, in this order */

  srtp         in;                     /**< SRTP keys of the peer */
  srtp         out;                    /**< and ours */
  usz          line_n;                 /**< sections of the offer */
  rtcpeer_line line[RTCSDP_MEDIA_MAX]; /**< as agreed */
  rtcpeer_tx   tx[RTCSDP_MEDIA_MAX];   /**< by section */
  rtcpeer_rx   rx[RTCPEER_IN];         /**< audio first */
  u8           pt_kind[128]; /**< RTCSDP_* each payload type ever stood for,
                              * 0 = none (RFC 3264 8.3.2) */
  u32 issued[SRTP_SSRC_MAX]; /**< every SSRC we ever took: none is taken
                              * twice under one key (RFC 7714 8.4) */
  u32 issued_n;              /**< entries used in issued */
  u8  due;                   /**< rtcpeer_settle() has work */

  rtcptm tm;        /**< when RTCP goes out */
  u64    member_ms; /**< last RTP or RTCP of the browser */
  u8     left;      /**< it said BYE for all it sent since then */
  u32    rr_ssrc;   /**< sends the RR and the feedback */
  u32    rtt_ms;    /**< 0 = unknown */
  u16    chan;      /**< stream of the channel messages go to */
  u16    sctp_port; /**< the browser's for that association */
  u16    want_port; /**< the one its last offer names, 0 = no data section */
  u16    our_port;  /**< ours in the last answer */
  u32    max_msg;   /**< longest message the peer takes */
  u32    ct_bps;    /**< b=CT of the session, RTCSDP_BW_NONE = no limit */
} rtcpeer_gen;

/** Packets and frames. */
typedef struct {
  rtpjb_slot audio[RTCPEER_AUDIO_IN][RTCPEER_AUDIO_SLOTS]; /**< of rx */
  rtpjb_slot video[RTCPEER_VIDEO_IN][RTCPEER_VIDEO_SLOTS]; /**< of rx */
  u8 frame[RTCPEER_VIDEO_IN][RTCPEER_FRAME_MAX]; /**< being put together */
  rtptx_slot hist[RTCPEER_HIST];                 /**< of tx */
} rtcpeer_store;

struct wired_rtc;

/** One slot of the table. */
typedef struct {
  rtcpeer_gen       g;    /**< all but what is below */
  struct wired_rtc* r;    /**< its table */
  rtcpeer_cc_last   last; /**< outlives the peer: wired_rtc_tally_of */
  rtcpeer_cc        cc;   /**< rate control */
  rtcdc             dc;   /**< the data channels */
  rtcpeer_store     st; /**< not wiped: nothing reads it before it is written */
  u32               idx;  /**< place in the table */
  u32               age;  /**< generations that ended */
  u32               busy; /**< calls running for it */
  u8                used; /**< holds a peer */
} rtcpeer;

#endif
