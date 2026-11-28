#ifndef SENTMETA_RECORD_H
#define SENTMETA_RECORD_H

#include "common/platform/sys/syscall.h"

/* RFC 9002 A.1: real sent-packet metadata. Fixed-length ring, no dynamic
 * allocation. Tracks per-PN time_sent / ack_eliciting / in_flight / sent_bytes
 * and a running total of in-flight bytes (RFC 9002 7.4 bytes_in_flight). */

#define SENTMETA_CAP 256

/** One tracked sent packet (RFC 9002 A.1.1). */
typedef struct {
  u64 pn;            /**< packet number */
  u64 time_sent;     /**< send time, in the caller's clock unit */
  usz sent_bytes;    /**< packet size */
  int ack_eliciting; /**< 1 if it carried an ack-eliciting frame */
  int in_flight;     /**< 1 if its bytes count in total_in_flight */
  int used;          /**< 1 while the slot holds a packet */
  int app;           /**< 1 if it carried application data (STREAM/DATAGRAM) */
} sentmeta_pkt;

/** The sent-packet ring and its running bytes-in-flight total. */
typedef struct {
  sentmeta_pkt pkts[SENTMETA_CAP]; /**< the ring; used marks a live slot */
  /** One bit per slot, set exactly while pkts[i].used: the walks of every
   * received ACK visit the live slots, not all SENTMETA_CAP. */
  u64 live[SENTMETA_CAP / 64];
  usz count;           /**< live slots */
  usz total_in_flight; /**< bytes of in-flight live slots */
} sentmeta;

void sentmeta_init(sentmeta* m);

/** A packet to record as sent. */
typedef struct {
  u64 pn;            /**< packet number */
  u64 time_sent;     /**< send time */
  int ack_eliciting; /**< 1 if it carries an ack-eliciting frame */
  int in_flight;     /**< 1 if its bytes count in total_in_flight */
  usz sent_bytes;    /**< packet size */
  int app;           /**< 1 if it carries application data (STREAM/DATAGRAM) */
} sentmeta_out;

/* RFC 9002 A.1 OnPacketSent: record one sent packet. Adds sent_bytes to
 * total_in_flight when the packet is in_flight. Returns 1, or 0 if full. */
int sentmeta_on_sent(sentmeta* m, const sentmeta_out* pkt);

/* Reclaim slot i: drop its bytes from total_in_flight and free the slot.
 * Shared by ACK (acked) and loss detection (lost) so the in-flight
 * accounting lives in one place (RFC 9002 7.4). */
void sentmeta_reclaim(sentmeta* m, usz i);

/* Keep pn tracked but stop counting n of its bytes (at most all of them) in
 * total_in_flight -- their owner accounts for them some other way. No-op if
 * pn is not tracked or not in flight. */
void sentmeta_uncount(sentmeta* m, u64 pn, usz n);

/* The bytes pn still counts in total_in_flight, 0 if it is not tracked or
 * not in flight. */
usz sentmeta_bytes(const sentmeta* m, u64 pn);

/* Index of the first live slot at or after from, or SENTMETA_CAP when
 * there is none: for (i = sentmeta_next(m, 0); i < SENTMETA_CAP;
 * i = sentmeta_next(m, i + 1)) visits the live slots in index order, also
 * when the body reclaims slot i. */
usz sentmeta_next(const sentmeta* m, usz from);

/* Index of the slot holding pn, or SENTMETA_CAP if not tracked. */
usz sentmeta_find(const sentmeta* m, u64 pn);

#endif
