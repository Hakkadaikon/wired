#ifndef WEBRTC_PEER_WIRED_RTC_H
#define WEBRTC_PEER_WIRED_RTC_H

#include "app/webrtc/peer/rtcpeer.h"

/**
 * @file
 * WebRTC peers: browsers that send this server Opus, VP8 and data channel
 * messages and receive them from it, over one UDP port.
 *
 * The server is an ICE-lite agent and the DTLS server, and carries every
 * m= section of an offer over one transport (BUNDLE, rtcp-mux). There are no
 * threads, no sockets and no clock: the caller passes datagrams and the time
 * in, and datagrams leave through wired_rtc_cfg.send. One wired_rtc belongs
 * to one thread.
 *
 * A peer is named by the number wired_rtc_accept() returns. It is never used
 * again for another peer, so a late call with an old one does nothing.
 *
 * Callbacks may make any call of this file but wired_rtc_on_udp() and
 * wired_rtc_tick(), also wired_rtc_close() for the
 * peer they are about: it then ends when the call that led to the callback
 * returns, and nothing more is reported for it but on_gone.
 */

/** Most peers of one table. */
#define WIRED_RTC_PEERS_MAX 64
/** An accepted offer whose browser did not finish ICE and DTLS in this time
 * ends. The time covers a user's slow answer path and a few lost flights;
 * an ICE restart does not extend it. */
#define WIRED_RTC_SETUP_MS 20000
/** A peer that is up ends, as on lost consent, when this long nothing came
 * that proves the browser is there now: a new SRTP, SRTCP or DTLS record, or
 * the answer to our own path check. ICE checks alone do not prove it, for an
 * ICE-lite agent cannot tell an old one from a new one (RFC 7675 5.1). Quiet
 * browsers were seen to send SRTCP at least every 6 s with any media section,
 * and with a data channel alone to answer the HEARTBEAT of every 30 s (RFC
 * 9260 8.3), of which two in a row may get lost. */
#define WIRED_RTC_SILENT_MS 120000
/** Largest datagram of media, checks and handshake: what WebRTC endpoints
 * assume every path carries (RFC 8831 5, RFC 9147 4.4). Messages use it too,
 * until probes have shown that the path takes more (RFC 8261 5), and always
 * with wired_rtc_cfg.no_df. */
#define WIRED_RTC_MTU 1200
/** Largest datagram wired_rtc_cfg.send is given: a probe or a message. With
 * the headers of IPv4 it fills 1500 octets, and those to an IPv6 address are
 * 20 octets smaller. */
#define WIRED_RTC_SEND_MAX 1472
/** Longest payload of wired_rtc_send_rtp(): an MTU less the RTP header (12),
 * the extensions for a MID and a transport-wide number (4 + 20) and the SRTP
 * tag (20). */
#define WIRED_RTC_PAYLOAD_MAX 1144
/** Longest datagram taken; browsers stay near the MTU. */
#define WIRED_RTC_DGRAM_MAX 2048
/** Least time between two on_keyreq for one section. */
#define WIRED_RTC_KEYREQ_MS 500

/** Priorities of wired_rtc_cfg, as in RFC 8835 4.1, for the DSCP of what is
 * sent (RFC 8837 5). 0, the default, marks nothing. */
enum {
  WIRED_RTC_PRIO_LOW,      /**< default forwarding */
  WIRED_RTC_PRIO_VERY_LOW, /**< LE: after everything else */
  WIRED_RTC_PRIO_MEDIUM,   /**< EF for audio, AF42 video, AF11 data */
  WIRED_RTC_PRIO_HIGH,     /**< EF for audio, AF41 video, AF21 data */
  WIRED_RTC_PRIOS          /**< number of them */
};

/** Memory for one peer. */
typedef rtcpeer wired_rtc_slot;

/** The table; see the struct. */
typedef struct wired_rtc wired_rtc;

/** What peers do. Every member must be set. m is the index of an m= section
 * of the offer, from 0. Views end with the call. */
typedef struct {
  void* ctx; /**< passed to each */
  /** ICE and DTLS are done: media may be sent. At most once. */
  void (*on_up)(void* ctx, usz peer);
  /** The peer ended. Exactly once for each accepted offer, whether it came
   * up or not; the slot is free again. */
  void (*on_gone)(void* ctx, usz peer);
  /** An audio packet, in order. */
  void (*on_rtp)(void* ctx, usz peer, usz m, const rtp_hdr* h);
  /** A whole VP8 frame; after a loss none until the next key frame. */
  void (*on_frame)(void* ctx, usz peer, usz m, wired_span vp8, int key);
  /** The browser needs a key frame of what m sends. */
  void (*on_keyreq)(void* ctx, usz peer, usz m);
  /** A data channel message, at most SCTP_MSG_MAX octets and maybe empty.
   * text is as the peer marked it, not checked to be UTF-8. */
  void (*on_msg)(void* ctx, usz peer, int text, wired_span msg);
} wired_rtc_cb;

/** Configuration; everything viewed must outlive the wired_rtc.
 * views: priv=caller, cert=caller, software=caller */
typedef struct {
  const u8*  priv;    /**< P-256 private key, 32 octets */
  wired_span cert;    /**< its certificate, DER, self-signed or not */
  rtcaddr    addr[2]; /**< where browsers reach the UDP port, one of
                       * each family: pairs that differ in our address only
                       * have one priority, and then it is unclear which one
                       * of several nominated pairs Firefox uses */
  usz addr_n;         /**< 1 or 2 */
  u8  loopback;       /**< 1 = addr may be a loopback address: browsers on
                       * this host only, for tests (RFC 8445 5.1.1.1) */
  u64   epoch_ms;     /**< UNIX time in ms when the now_ms clock read 0 */
  void* send_ctx;     /**< passed to send */
  /** Send one datagram of at most WIRED_RTC_SEND_MAX octets. It may be
   * lost; nothing waits for it. One that the path is too small for has to be
   * dropped, not fragmented (or see no_df): probes find that out. dscp is the
   * code point to mark it with, 0 to 63, where the platform can. */
  void (*send)(void* ctx, const rtcaddr* to, u8 dscp, wired_span dg);
  wired_rtc_cb cb; /**< what peers do */
  u8 audio_prio;   /**< WIRED_RTC_PRIO_*; networks may drop or remark EF,
                    * and mostly honour it only where they manage it */
  u8  video_prio;  /**< likewise */
  u8  data_prio;   /**< likewise, for all data channels together */
  u32 audio_bps;   /**< most RTP a browser shall send in one audio section,
                    * in bit/s: b=TIAS and b=AS of the answer; 0 = say
                    * nothing */
  u32 video_bps;   /**< likewise for a video section */
  u8  rtcp_pct;    /**< RTCP bandwidth, percent of the media bandwidth; 0 =
                    * 5 (RFC 3550 6.2) */
  u8         rtcp_tx_pct; /**< part of it for senders, percent; 0 = 25 */
  wired_span software;    /**< SOFTWARE attribute of STUN messages to browsers
                           * that hold credentials, UTF-8 of at most
                           * ICELITE_SOFTWARE_MAX octets; empty = none, since it
                           * tells them what runs here (RFC 8489 16.1.2) */
  /** 1 = send may leave datagrams without the DF bit: then the path is not
   * probed, since a probe that arrives in fragments says nothing about it
   * (RFC 8899 3), and no datagram is longer than WIRED_RTC_MTU. 0 = none is
   * ever fragmented. */
  u8 no_df;
} wired_rtc_cfg;

/** Events without a peer to report them to, for the caller to log at its
 * own rate. */
typedef struct {
  u64 refused;    /**< offers */
  u64 stray;      /**< datagrams of no peer, or of no known protocol */
  u64 stun_muted; /**< STUN errors over the rate */
  u64 handshakes; /**< DTLS handshakes that failed */
  u64 timeouts;   /**< peers that never came up */
  u64 lapsed;     /**< peers whose consent ended, or silent */
  u64 srtp_bad;   /**< SRTP and SRTCP that did not open: forged, or of a stream
                   * after SRTP_SSRC_MAX others, which is not looked at */
  /** SRTP and SRTCP whose number had come before or is too old: sent again
   * twice, late or a replay. Refused before the tag is checked. */
  u64 replayed;
  u64 unrouted; /**< authentic RTP of no section */
  u64 breakers; /**< RTP circuit breakers that tripped (RFC 8083) */
} wired_rtc_counts;

/** A table of peers; the slots are the caller's. */
struct wired_rtc {
  wired_rtc_cfg    cfg;     /**< as given */
  wired_rtc_slot*  slots;   /**< the memory of the peers */
  usz              n;       /**< number of slots */
  u8               fp[32];  /**< SHA-256 of cfg.cert */
  u8               stopped; /**< no more offers */
  u64              now_ms;  /**< the latest time passed in */
  wired_rtc_counts counts;  /**< since wired_rtc_init() */
};

/**
 * Prepare a table.
 *
 * @param r     the table
 * @param cfg   copied
 * @param slots memory for n peers, about 3.5 MB each
 * @param n     1 to WIRED_RTC_PEERS_MAX
 * @return 1, or 0 when cfg or n cannot be used: also when an address is
 *         loopback without cfg.loopback, or unspecified, link-local,
 *         site-local, or IPv4 written as IPv6
 */
int wired_rtc_init(
    wired_rtc* r, const wired_rtc_cfg* cfg, wired_rtc_slot* slots, usz n);

/**
 * Take a browser's SDP offer.
 *
 * @param r      the table
 * @param now_ms monotonic time
 * @param offer  the SDP; nothing keeps a view of it
 * @param answer receives the SDP answer, appended; RTCSDP_ANSWER_MAX octets
 *               are enough (see there for the exception)
 * @return the peer, or -1 (nothing is reported, answer is unchanged): not an
 *         offer this server can take, no free slot, or after wired_rtc_stop()
 */
int wired_rtc_accept(
    wired_rtc* r, u64 now_ms, wired_span offer, wired_obuf* answer);

/**
 * Take another offer of a peer on the same connection (RFC 3264 8). It may
 * restart ICE, add sections behind the others, change what a section does,
 * stop one (port 0) or put another in the place of a stopped one, and add,
 * end or renew the data channel's association. The peer stays up: neither
 * on_up nor on_gone is called for it. m is the index in the newest offer.
 *
 * What makes the offer another session is refused: another certificate,
 * a=tls-id or o= session, fewer sections, another a=mid, kind or MID
 * extension ID of a live section, a payload type that meant the other codec,
 * other ICE options without a restart, and no usable section at all. So is an
 * offer older than the last one, a changed one with the same o= version, and
 * one that needs an SSRC after SRTP_SSRC_MAX of them. Keep the peer or close
 * it, and accept an offer of a new connection.
 *
 * From a callback about this peer, streams and association follow when the
 * outermost callback has returned; until then a further offer is refused.
 *
 * @param r      the table
 * @param now_ms clock
 * @param peer   from wired_rtc_accept()
 * @param offer  the SDP
 * @param answer receives the SDP answer, for the same offer again the same
 * @return 1, or 0: nothing changed, and answer is as before
 */
int wired_rtc_reoffer(
    wired_rtc* r, u64 now_ms, usz peer, wired_span offer, wired_obuf* answer);

/** Process one datagram of the classes RTCDEMUX_STUN, RTCDEMUX_DTLS and
 * RTCDEMUX_RTP; any other is dropped. */
void wired_rtc_on_udp(
    wired_rtc* r, u64 now_ms, const rtcaddr* from, wired_mspan dg);

/** Run the timers. Call it every 10 to 20 ms: a lost video packet is asked
 * for no sooner. */
void wired_rtc_tick(wired_rtc* r, u64 now_ms);

/**
 * Send one RTP packet.
 *
 * @param r       the table
 * @param peer    the peer
 * @param m       a section the browser receives on
 * @param ts      time of the payload in clock units (Opus 48000 Hz, VP8
 *                90000 Hz), from any origin
 * @param marker  the M bit: last packet of a video frame
 * @param payload 1 to WIRED_RTC_PAYLOAD_MAX octets, with the VP8 descriptor
 * @return 1 sent, 0 = not up, no such section, too long or, for video, over
 *         what the path takes: the rest up to the next key frame is refused
 *         too
 */
int wired_rtc_send_rtp(
    wired_rtc* r, usz peer, usz m, u32 ts, int marker, wired_span payload);

/** What the path to the browser takes now, over all sections, in kbit/s; the
 * offer's b= limits are applied. 0 = not up, or the browser receives on no
 * section, or takes less than 1 kbit/s (b=). Poll it. */
u32 wired_rtc_send_kbps(wired_rtc* r, usz peer);

/** 1 = a key frame sent on video section m now would be taken, 0 = not: over
 * the rate, or the section rests after it was. Ask the source for none
 * then. */
int wired_rtc_wants_video(wired_rtc* r, usz peer, usz m);

/** What was asked for, sent again and lost since peer was accepted, for audio
 * (kind 0) or video (kind 1). Also in on_gone and after it, until another
 * peer takes the slot. @return 1, or 0 = out is not written */
int wired_rtc_tally_of(
    const wired_rtc* r, usz peer, int kind, wired_rtc_tally* out);

/** Ask the browser to send at most kbps on the video section m, 0 = no limit
 * any more. Repeated until changed, or until an offer ends what the browser
 * sends on m. @return 1, or 0 when the browser cannot be asked (no goog-remb
 * in its offer) or sends no video on m; for kbps 0 always 1, but for a peer
 * that is gone 0 */
int wired_rtc_limit(wired_rtc* r, usz peer, usz m, u32 kbps);

/** Leave out one RTP sequence number: the browser then knows that something
 * is missing. At most 1000 in a row. Nothing happens on a video section that
 * waits for a key frame after wired_rtc_send_rtp() refused a packet: it goes
 * on with that one, and nothing is missing before it. */
void wired_rtc_skip_seq(wired_rtc* r, usz peer, usz m);

/** Ask the browser for a key frame of the video it sends on m. */
void wired_rtc_ask_key(wired_rtc* r, usz peer, usz m);

/**
 * Send a message on the data channel the browser opened.
 *
 * @return 1 = it will arrive unless the peer ends, 0 = no channel yet, no
 *         room now, or longer than the browser takes
 */
int wired_rtc_send_msg(wired_rtc* r, usz peer, int text, wired_span msg);

/** End a peer: RTCP BYE, SCTP ABORT and DTLS close_notify go out when it is
 * up. Messages not yet delivered are lost. on_gone is called before this
 * returns, or later when called from a callback about the same peer. */
void wired_rtc_close(wired_rtc* r, usz peer);

/** End every peer and refuse all further offers. */
void wired_rtc_stop(wired_rtc* r, u64 now_ms);

/** The address of a datagram from an IPv6 socket, where an IPv4 peer shows
 * as ::ffff:a.b.c.d.
 *
 * @param ip   16 octets, network byte order
 * @param port host byte order */
static inline rtcaddr wired_rtc_addr_in(const u8* ip, u16 port) {
  static const u8 v4[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  int     is_v4 = bytes_span_eq(wired_span_of(ip, 12), wired_span_of(v4, 12));
  usz     skip  = is_v4 ? 12 : 0;
  rtcaddr a     = {.port = port, .v6 = skip == 0};
  bytes_memcpy(a.addr, ip + skip, 16 - skip);
  return a;
}

/** The reverse, for sending.
 *
 * @param a  the address
 * @param ip receives 16 octets */
static inline void wired_rtc_addr_out(const rtcaddr* a, u8* ip) {
  usz skip = 16 - rtcaddr_len(a);
  bytes_memset(ip, 0, 16);
  if (skip) {
    bytes_memset(ip + 10, 0xff, 2);
  }
  bytes_memcpy(ip + skip, a->addr, 16 - skip);
}

#endif
