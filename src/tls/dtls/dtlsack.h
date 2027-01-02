#ifndef TLS_DTLS_DTLSACK_H
#define TLS_DTLS_DTLSACK_H

#include "common/bytes/span/span.h"

/* RFC 9147 7: the ACK message, content type 26:
 * RecordNumber record_numbers<0..2^16-1>, each epoch(8) sequence(8). */

/* Records of the client's last flight, a few retransmissions included. */
#define DTLSACK_MAX 16
#define DTLSACK_LEN (2 + 16 * DTLSACK_MAX)

/** A RecordNumber (RFC 9147 4). */
typedef struct {
  u64 epoch; /**< keys it was protected with */
  u64 seq;   /**< its number within the epoch */
} dtlsack_rn;

/** What has been received and not acknowledged. */
typedef struct {
  dtlsack_rn rn[DTLSACK_MAX]; /**< ascending, n in use */
  usz        n;               /**< records held */
  int        now;             /**< send at the end of this datagram */
  u64        at;              /**< send at this time; 0: not scheduled */
} dtlsack;

/* Add a record; when full the lowest number, the longest known, goes. */
void dtlsack_add(dtlsack* a, dtlsack_rn rn);

/* Write the ACK body to out; returns its length. */
usz dtlsack_write(const dtlsack* a, u8 out[DTLSACK_LEN]);

/* The record numbers of a received ACK body: *list views them, 16 bytes
 * each. 0 when malformed. */
int dtlsack_parse(wired_span body, wired_span* list);

/* Entry i of a parsed list. */
dtlsack_rn dtlsack_at(wired_span list, usz i);

#endif
