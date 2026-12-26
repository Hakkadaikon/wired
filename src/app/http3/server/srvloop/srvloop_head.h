#ifndef SRVLOOP_HEAD_H
#define SRVLOOP_HEAD_H

#include "app/http3/server/srvloop/srvloop_closed.h"
#include "common/platform/sys/syscall.h"

/* The cut-header table of wired_srvloop. Included by srvloop_wt.h, behind
 * the stream caps it is sized by. */

/** Entries: every client bidi and uni stream the advertised limits let the
 * peer hold open at once, so no header waits for a free one. */
#define WIRED_SRVLOOP_HEAD_MAX \
  (WIRED_SRVLOOP_MAX_STREAMS + WIRED_SRVLOOP_MAX_WT_UNI_STREAMS)

/** Bytes kept of a stream's cut header: two varints of up to 8 bytes (RFC
 * 9000 16), the stream type and a WebTransport session id. */
#define WIRED_SRVLOOP_HEAD_CAP 16

/** RFC 9000 2.2: the leading bytes of a client stream whose first frame
 * ended inside its header, joined until the header is whole
 * (dispatch_head.c). */
typedef struct {
  u64 stream_id;                    /**< the stream */
  u8  used;                         /**< 1 while the entry is held */
  u8  n;                            /**< bytes valid in data, from offset 0 */
  u8  fin;                          /**< the stream ends inside data */
  u8  data[WIRED_SRVLOOP_HEAD_CAP]; /**< the stream's first bytes */
} wired_srvloop_head;

/** The table. */
typedef struct {
  wired_srvloop_head e[WIRED_SRVLOOP_HEAD_MAX]; /**< the entries */
  u8 n; /**< entries in use: 0 lets every other frame skip the table */
  /** RFC 9000 4.6: client uni streams that ended before they had a slot
   * (srvloop_uni_end): their stream credit is counted here, once. */
  wired_srvloop_closed ended;
  usz ended_n; /**< of those, the ones srvrun has not granted yet */
} wired_srvloop_heads;

#endif
