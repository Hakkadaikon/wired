#ifndef PIPELINE_FRAMEWALK_H
#define PIPELINE_FRAMEWALK_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** RFC 9000 12.4: walk a decrypted payload frame by frame. Each frame begins
 * with its type as a varint; the walker reports the type and advances past the
 * whole frame. Frame lengths are measured with the existing frame decoders, so
 * only the frame kinds with a decoder (PADDING, PING, ACK, CRYPTO, STREAM,
 * CONNECTION_CLOSE, HANDSHAKE_DONE, and DATAGRAM per RFC 9221 5) can be
 * walked; any other kind stops the walk (framewalk_next returns 0). */

typedef struct {
  const u8* cur;
  usz       remaining;
} framewalk;

void framewalk_init(framewalk* it, const u8* frames, usz len);

/** One yielded frame: its type varint, where it starts, and the bytes left
 * from this frame onward (including it). */
typedef struct {
  u64       type;
  const u8* start;
  usz       remaining;
} framewalk_item;

/* Yield the next frame into *out. Returns 1 on success, 0 at end of input or
 * on a frame the walker cannot measure. */
int framewalk_next(framewalk* it, framewalk_item* out);

/** RFC 9000 13.2 / RFC 9002 2: 1 if any frame in the payload is
 * ack-eliciting (anything but PADDING, ACK, PATH_ACK, CONNECTION_CLOSE). */
int framewalk_ack_eliciting(wired_span pl);

/** RFC 9000 9.1: 1 if any frame in the payload is not a probing frame
 * (PADDING, NEW_CONNECTION_ID, PATH_NEW_CONNECTION_ID, PATH_CHALLENGE,
 * PATH_RESPONSE). */
int framewalk_non_probing(wired_span pl);

/** The frame kinds in pl, one bit per kind: bit (1u << k) is set when a
 * frame of frame_kind k is present. Stops where every other walk stops (the
 * first frame that does not parse), so a caller can skip a kind-filtered
 * walk of the same payload when its kinds are not in the result. */
u32 framewalk_kinds(wired_span pl);

/** RFC 10069 4: the frames of the multipath extension are sent only in 1-RTT
 * packets. The part of pl before the first of them, all of pl without one: a
 * reader of an Initial that does not check its frames (the boot, before
 * srvloop_payload_error) stops there, as at any unknown type. */
wired_span framewalk_before_mp(wired_span pl);

/** framewalk_ack_eliciting / framewalk_non_probing of a payload whose
 * framewalk_kinds is already at hand: the same answer without a walk (a
 * walked frame's kind is never FK_UNKNOWN, the walk stops there). */
int framewalk_kinds_ack_eliciting(u32 kinds);
int framewalk_kinds_non_probing(u32 kinds);

#endif
