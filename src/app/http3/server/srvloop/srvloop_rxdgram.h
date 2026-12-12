#ifndef APP_HTTP3_SERVER_SRVLOOP_SRVLOOP_RXDGRAM_H
#define APP_HTTP3_SERVER_SRVLOOP_SRVLOOP_RXDGRAM_H

/* The received-DATAGRAM queue's sizes and entry, split out of srvloop_wt.h
 * (which includes this) to keep that header under the per-file size gate. */

#include "common/platform/sys/syscall.h"

/** RFC 9221 5: how many received QUIC DATAGRAM frames one connection queues
 * before a future consumer (a WebTransport session, Phase 7b Slice 2) drains
 * them. Datagrams are unordered/unreliable per RFC 9221, so — unlike the
 * single-slot send side — the receive side uses a small fixed queue rather
 * than one overwritable slot: losing an already-arrived datagram to a same-step
 * overwrite is a worse user-visible bug than the send side's "last write wins"
 * (see rx_datagram_n's overflow policy in srvloop_wt.h). Sized to a full
 * receive batch of coalesced tiny datagrams: 16 packets per step (srvrun's
 * receive batch) x ~16 sub-80-byte frames per 1252-byte packet. A real client
 * (flupke's transfer-datagram-receive) coalesces ~9 "GET <file>" datagrams
 * per packet and fires 200 in one burst; the old depth of 4 dropped 129 of
 * them with zero network loss. */
#define WIRED_SRVLOOP_MAX_RX_DATAGRAMS 256

/** Byte capacity of one queued received QUIC DATAGRAM's payload (RFC 9221
 * 5/3). 1200 comfortably covers a max_datagram_frame_size-bounded HTTP
 * Datagram (RFC 9297 2.1: quarter-stream-id varint, up to 8 bytes, plus up to
 * ~998 bytes of application payload under a typical ~1200-byte
 * max_datagram_frame_size) without truncating it on receive. */
#define WIRED_SRVLOOP_RX_DATAGRAM_CAP 1200

/** One queued received QUIC DATAGRAM frame's payload (RFC 9221 5). Copied
 * (not a view) since the source packet buffer does not outlive the step. */
typedef struct {
  u8  buf[WIRED_SRVLOOP_RX_DATAGRAM_CAP]; /**< the datagram's payload bytes */
  usz len;                                /**< bytes valid in buf */
} wired_srvloop_rx_datagram;

#endif
