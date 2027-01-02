#ifndef WEBRTC_DCEP_RTCDC_H
#define WEBRTC_DCEP_RTCDC_H

#include "app/webrtc/sctp/sctp.h"

/**
 * @file
 * WebRTC data channels (RFC 8831) opened in-band with DCEP (RFC 8832),
 * over the SCTP association this owns. Callbacks may call rtcdc_send,
 * rtcdc_open and rtcdc_close.
 */

/** Channels at once; the peer's further ones are closed again. */
#define RTCDC_MAX 32

/** Messages put together at once out of the pieces that SCTP hands over when
 * its receive store runs full, which takes more than three of the largest
 * messages under way at once, on channels of their own and with I-DATA.
 * A channel whose message is one too many is closed: to hold it back by the
 * window instead would hold back all of them, for ever. */
#define RTCDC_PARTS 2

/** Longest label and longest protocol, in bytes. */
#define RTCDC_NAME_MAX 256

/** The caller's side; every member must be set. */
typedef struct {
  void* ctx; /**< passed to every callback */
  /** One SCTP packet for one DTLS record; for its size see sctp_io.send. */
  void (*send)(void* ctx, wired_span pkt);
  void (*on_up)(void* ctx);            /**< channels may be opened */
  void (*on_down)(void* ctx, int why); /**< SCTP_DOWN_*, after on_close */
  /** A channel is ready. Label and protocol are the peer's (bytes it
   * claims are UTF-8); both are empty for one opened with rtcdc_open. */
  void (*on_open)(void* ctx, u16 sid, wired_span label, wired_span protocol);
  /** One message; text is not checked to be UTF-8. */
  void (*on_msg)(void* ctx, u16 sid, int text, wired_span msg);
  void (*on_close)(void* ctx, u16 sid); /**< sid may be used again */
} rtcdc_io;

/** What a channel does with its messages. */
typedef struct {
  int unordered; /**< 1: messages may overtake each other */
  u16 pr_kind;   /**< SCTP_PR_* */
  u32 pr_value;  /**< retransmissions, or milliseconds */
  u16 priority;  /**< weight among channels that have data waiting (RFC 8831
                  * 6.4): 128, 256, 512 or 1024 are the usual ones; 0 = 256 */
} rtcdc_opt;

/** Internal: one channel. */
typedef struct {
  u16       sid;     /**< stream id */
  u8        st;      /**< RTCDC_* */
  u8        heard;   /**< any message came: unordered sending is allowed */
  u8        ack_due; /**< DATA_CHANNEL_ACK did not fit yet */
  u8        in_done; /**< the peer reset its stream */
  rtcdc_opt opt;     /**< ordering and reliability */
} rtcdc_chan;

/** Internal: a message in pieces. */
typedef struct {
  u16 sid;             /**< its channel */
  u8  used;            /**< 0 = free */
  u32 n;               /**< bytes so far */
  u8  b[SCTP_MSG_MAX]; /**< those bytes */
} rtcdc_part;

/** All channels of one peer. */
typedef struct {
  sctp       s;                 /**< the association */
  int        odd;               /**< we open odd streams: the DTLS server */
  rtcdc_chan ch[RTCDC_MAX];     /**< free ones have st 0 */
  rtcdc_part part[RTCDC_PARTS]; /**< messages in pieces */
} rtcdc;

/** Prepare; dtls_client tells our DTLS role (RFC 8832 6). 0 = no random
 * numbers. */
int rtcdc_init(rtcdc* d, const sctp_cfg* cfg, int dtls_client);

/** DTLS is up: start the association. */
void rtcdc_connect(rtcdc* d, u64 now_ms, const rtcdc_io* io);

/** One DTLS record's payload. */
void rtcdc_on_packet(rtcdc* d, u64 now_ms, wired_span pkt, const rtcdc_io* io);

/** Timers; call at least every 50 ms or so. */
void rtcdc_tick(rtcdc* d, u64 now_ms, const rtcdc_io* io);

/**
 * Open a channel; on_open tells when the peer took it, but messages may be
 * sent at once.
 *
 * @param d        channels
 * @param now_ms   clock
 * @param opt      ordering and reliability, both directions
 * @param label    UTF-8, at most RTCDC_NAME_MAX bytes
 * @param protocol UTF-8, at most RTCDC_NAME_MAX bytes
 * @param io       callbacks
 * @return the stream id, or -1: not up, table full or no room
 */
int rtcdc_open(
    rtcdc*           d,
    u64              now_ms,
    const rtcdc_opt* opt,
    wired_span       label,
    wired_span       protocol,
    const rtcdc_io*  io);

/** Send one message, which may be empty. 0 = not sent: no such channel, no
 * room, too long, or its stream was just used by another channel whose end
 * the peer has yet to acknowledge. */
int rtcdc_send(
    rtcdc*          d,
    u64             now_ms,
    u16             sid,
    int             text,
    wired_span      msg,
    const rtcdc_io* io);

/** Close a channel (RFC 8831 6.7); on_close follows once both directions
 * are reset. */
void rtcdc_close(rtcdc* d, u64 now_ms, u16 sid, const rtcdc_io* io);

/** Send ABORT and end the association: on_close for every channel, then
 * on_down with SCTP_DOWN_LOCAL. Nothing when it has not started. */
void rtcdc_abort(rtcdc* d, u64 now_ms, const rtcdc_io* io);

#endif
