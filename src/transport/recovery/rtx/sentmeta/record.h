#ifndef SENTMETA_RECORD_H
#define SENTMETA_RECORD_H

#include "common/platform/sys/syscall.h"
#include "transport/recovery/congestion/drate/drate.h"

/* RFC 9002 A.1: real sent-packet metadata. Fixed-length ring, no dynamic
 * allocation. Tracks per-PN time_sent / ack_eliciting / in_flight / sent_bytes
 * and a running total of in-flight bytes (RFC 9002 7.4 bytes_in_flight). */

#define SENTMETA_CAP 256

/** One tracked sent packet (RFC 9002 A.1.1). */
typedef struct {
  u64        pn;         /**< packet number */
  u64        time_sent;  /**< send time, in the caller's clock unit */
  drate_snap snap;       /**< delivery-rate state at the send */
  u16        sent_bytes; /**< packet size */
  u16        held; /**< bytes of it counted elsewhere (sentmeta_uncount) */
  /* One bit each: five whole bytes would grow the record to 56 bytes. */
  u8 ack_eliciting : 1; /**< 1 if it carried an ack-eliciting frame */
  u8 in_flight : 1;     /**< 1 if its bytes count in total_in_flight */
  u8 used : 1;          /**< 1 while the slot holds a packet */
  u8 app : 1;   /**< 1 if it carried application data (STREAM/DATAGRAM) */
  u8 probe : 1; /**< 1 if it is a PMTU probe (RFC 9000 14.4) */
} sentmeta_pkt;

_Static_assert(sizeof(sentmeta_pkt) == 48, "sentmeta_pkt must stay 48 bytes");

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
  u64        pn;            /**< packet number */
  u64        time_sent;     /**< send time */
  int        ack_eliciting; /**< 1 if it carries an ack-eliciting frame */
  int        in_flight;     /**< 1 if its bytes count in total_in_flight */
  u16        sent_bytes;    /**< packet size */
  int        app;   /**< 1 if it carries application data (STREAM/DATAGRAM) */
  drate_snap snap;  /**< delivery-rate state at the send */
  int        probe; /**< 1 if it is a PMTU probe (RFC 9000 14.4) */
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

/* Index of the first live slot at or after from, or SENTMETA_CAP when
 * there is none: for (i = sentmeta_next(m, 0); i < SENTMETA_CAP;
 * i = sentmeta_next(m, i + 1)) visits the live slots in index order, also
 * when the body reclaims slot i. */
usz sentmeta_next(const sentmeta* m, usz from);

/* Index of the slot holding pn, or SENTMETA_CAP if not tracked. */
usz sentmeta_find(const sentmeta* m, u64 pn);

#endif
