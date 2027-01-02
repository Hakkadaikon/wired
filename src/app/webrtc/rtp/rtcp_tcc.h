#ifndef APP_WEBRTC_RTP_RTCP_TCC_H
#define APP_WEBRTC_RTP_RTCP_TCC_H

#include "app/webrtc/rtp/rtcp.h"
#include "app/webrtc/rtp/rtcp_ccfb.h"

/** @file
 * Transport-wide congestion control feedback
 * (draft-holmer-rmcat-transport-wide-cc-extensions-01): every packet of a
 * connection has a number in a header extension, and the receiver reports
 * when each of them came. What browsers offer today in place of RFC 8888. */

/** FMT of RTCP_PT_RTPFB. */
#define RTCP_FMT_TCC 15

/** Most packets one report is read for. One that names more is not used: at
 * 100 ms between two reports that is 20000 packets per second. */
#define RTCP_TCC_MAX 2048

/** Times are in units of 250 us, on the clock of who reports. */
#define RTCP_TCC_PER_MS 4

/** What a report says about one packet. */
typedef struct {
  u16 seq;  /**< its number */
  u8  got;  /**< 1 = it came */
  u8  when; /**< 1 = at is set */
  i64 at;   /**< when */
} rtcp_tcc_pkt;

/** A report being read.
 * views: fci=caller (into the datagram) */
typedef struct {
  wired_span fci;   /**< the feedback control information */
  u16        seq;   /**< number of the next packet */
  u32        left;  /**< packets to come */
  usz        chunk; /**< place of the chunk being read */
  u32        k;     /**< symbols of it that are done */
  usz        delta; /**< place of the next time */
  i64        at;    /**< time of the last packet that came */
} rtcp_tcc_rd;

/** Begin to read p.
 * @return 1, or 0 when p is no such report, is cut short or names more than
 *         RTCP_TCC_MAX packets */
int rtcp_tcc_open(const rtcp_pkt* p, rtcp_tcc_rd* r);

/** The next packet. @return 1, or 0 at the end or where a time is missing */
int rtcp_tcc_next(rtcp_tcc_rd* r, rtcp_tcc_pkt* k);

/** Append a report on all that came since the last one, and start the next.
 *
 * @param out gets the packet
 * @param sender SSRC of the report
 * @param media any stream it is about
 * @param l     arrivals by transport-wide number
 * @param count number of reports before this one; goes up by one
 * @return octets, or 0 (nothing changed) when nothing came or it does not
 *         fit */
usz rtcp_put_tcc(
    wired_obuf* out, u32 sender, u32 media, rtcp_cc_log* l, u8* count);

#endif
