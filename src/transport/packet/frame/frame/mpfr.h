#ifndef FRAME_MPFR_H
#define FRAME_MPFR_H

#include "common/platform/sys/syscall.h"
#include "transport/packet/frame/frame/ack.h"
#include "transport/packet/frame/frame/ncid.h"

/** RFC 10069 4: the frames of the multipath extension, sent only in 1-RTT
 * packets. The codecs check a frame's shape; whether its path ID or sequence
 * number is allowed is the caller's to decide. */

#define MPFR_PATH_ACK 0x3e
#define MPFR_PATH_ACK_ECN 0x3f
#define MPFR_PATH_ABANDON 0x3e75
#define MPFR_PATH_STATUS_BACKUP 0x3e76
#define MPFR_PATH_STATUS_AVAILABLE 0x3e77
#define MPFR_PATH_NEW_CONNECTION_ID 0x3e78
#define MPFR_PATH_RETIRE_CONNECTION_ID 0x3e79
#define MPFR_MAX_PATH_ID 0x3e7a
#define MPFR_PATHS_BLOCKED 0x3e7b
#define MPFR_PATH_CIDS_BLOCKED 0x3e7c

/** A frame that is a type and one or two varints: every type but PATH_ACK and
 * PATH_NEW_CONNECTION_ID. */
typedef struct {
  /** One of the MPFR_* types. */
  u64 type;
  /** The fields in wire order; v[1] is 0 for MAX_PATH_ID and
   * PATHS_BLOCKED. */
  u64 v[2];
} mpfr_pair;

/* Encoders write at most cap bytes and return how many, 0 when the frame does
 * not fit or is not valid. Decoders read a frame at p (n readable, its type
 * first) and return the bytes read, 0 when it is malformed, truncated or of
 * another type. */
usz mpfr_pair_encode(u8* out, usz cap, const mpfr_pair* f);
usz mpfr_pair_decode(const u8* p, usz n, mpfr_pair* f);

/* PATH_NEW_CONNECTION_ID (RFC 10069 4.4): f as in NEW_CONNECTION_ID. */
usz mpfr_ncid_encode(u8* out, usz cap, u64 path_id, const ncid_frame* f);
usz mpfr_ncid_decode(const u8* p, usz n, u64* path_id, ncid_frame* f);

/* PATH_ACK (RFC 10069 4.1): f as in ACK, has_ecn selecting type 0x3f. */
usz mpfr_ack_encode(u8* out, usz cap, u64 path_id, const ack_frame* f);
usz mpfr_ack_decode(const u8* p, usz n, u64* path_id, ack_frame* f);

#endif
