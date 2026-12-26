#ifndef APP_HTTP3_SERVER_SRVLOOP_SRVLOOP_CTRL_H
#define APP_HTTP3_SERVER_SRVLOOP_SRVLOOP_CTRL_H

/* The peer's control stream as wired_srvloop holds it, split out of
 * srvloop_wt.h (which includes this) for the per-file size gate. */

#include "common/platform/sys/syscall.h"

/** Byte capacity of the peer control stream's reassembly buffer (RFC 9114
 * 6.2.1, RFC 9218 7.1). Holds the stream's bytes AFTER the leading 0x00 type
 * varint -- SETTINGS plus any number of PRIORITY_UPDATE frames comfortably
 * fit; a real peer's control stream is a handful of small frames, not a bulk
 * transfer, so this need not match a WT stream's throughput-sized window. */
#define WIRED_SRVLOOP_CTRL_BUF_CAP 512

/** The peer's control stream, reassembled across datagrams (RFC 9000 2.2)
 * past its leading type varint, so its HTTP/3 frames (SETTINGS, GOAWAY,
 * PRIORITY_UPDATE, ...) can be walked once fully buffered up to `parsed`.
 * Offset-indexed like wired_srvloop_stream_slot's req_buf: a frame spanning
 * more than one STREAM frame (curl splits SETTINGS from a later
 * PRIORITY_UPDATE) still lands contiguously. Walked frames are reclaimed
 * (base moves past them), so only the unparsed backlog must fit; a chunk
 * reaching past it latches wired_srvloop.ctrl_overflow. */
typedef struct {
  u8  buf[WIRED_SRVLOOP_CTRL_BUF_CAP]; /**< offset-indexed control bytes */
  u64 base;                            /**< post-type stream offset of buf[0] */
  usz len;       /**< highest offset+len written into buf */
  usz parsed;    /**< bytes already walked as complete HTTP/3 frames */
  u8  open;      /**< a 0x00-typed offset-0 uni frame claimed the stream */
  u8  type_len;  /**< bytes the type varint took on the wire (RFC 9000 16) */
  u64 stream_id; /**< the claimed stream's id; later chunks must match */
} wired_srvloop_ctrl_stream;

#endif
