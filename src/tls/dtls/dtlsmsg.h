#ifndef TLS_DTLS_DTLSMSG_H
#define TLS_DTLS_DTLSMSG_H

#include "common/bytes/span/span.h"

/* Handshake messages over datagrams, receive side (RFC 9147 5.2, 5.5; RFC
 * 6347 4.2.2, 4.2.3): fragments in any order, overlapping or repeated,
 * become whole messages in message_seq order. */

#define DTLSMSG_HDR 12 /* type(1) length(3) message_seq(2) off(3) len(3) */
/* Messages held at once: the longest client flight has four (1.2:
 * Certificate, ClientKeyExchange, CertificateVerify, Finished). */
#define DTLSMSG_SLOTS 5
/* All held messages together, headers included. A browser's ClientHello is
 * 1.5 KB and its self-signed certificate 300 bytes; the rest is for larger
 * key shares and certificates. */
#define DTLSMSG_ARENA 8192 /* a multiple of 8 */

/** One fragment; p views flen bytes of the record. */
typedef struct {
  u8        type;  /**< handshake message type */
  u32       len;   /**< of the whole message */
  u32       seq;   /**< message_seq */
  u32       off;   /**< where it starts in the body */
  u32       flen;  /**< bytes of body it carries */
  const u8* p;     /**< those bytes */
  u64       epoch; /**< of the record; set by the caller */
} dtlsmsg_frag;

/** A message being put together. */
typedef struct {
  u32 at;    /**< in buf: header, then body */
  u32 len;   /**< bytes of body */
  u32 got;   /**< distinct body bytes held */
  u64 epoch; /**< of the records its fragments came in */
  u8  type;  /**< handshake message type */
  u8  live;  /**< 0: free */
} dtlsmsg_slot;

/** Reassembly of the peer's messages. */
typedef struct {
  dtlsmsg_slot slot[DTLSMSG_SLOTS];    /**< by message_seq % DTLSMSG_SLOTS */
  u32          next;                   /**< message_seq to deliver */
  u32          used;                   /**< of buf, a multiple of 8 */
  u8           buf[DTLSMSG_ARENA];     /**< the held messages */
  u8           map[DTLSMSG_ARENA / 8]; /**< which bytes of buf are held */
} dtlsmsg;

/** A complete message. raw is the message as if sent in one fragment: the
 * 12-byte header, then the body. */
typedef struct {
  u8         type;  /**< handshake message type */
  u64        epoch; /**< of the records it came in */
  wired_span raw;   /**< valid until the next dtlsmsg_add */
} dtlsmsg_whole;

/* Take the fragment at rec.p[*at] and step past it; 0 when truncated,
 * when its range leaves the message, or for an empty part of one that is
 * not. */
int dtlsmsg_take(wired_span rec, usz* at, dtlsmsg_frag* f);

/* seq 0 is next. */
void dtlsmsg_init(dtlsmsg* m);

enum {
  DTLSMSG_KEPT,    /* stored, in order */
  DTLSMSG_GAP,     /* stored, but not the next bytes expected */
  DTLSMSG_OLD,     /* of a message already delivered */
  DTLSMSG_REFUSED, /* no room, too far ahead, or from an older epoch */
  DTLSMSG_CONFLICT /* contradicts bytes, type or length already held */
};

/* Store f. Everything but KEPT and GAP leaves m as it was. */
int dtlsmsg_add(dtlsmsg* m, const dtlsmsg_frag* f);

/* Forget what is held of f's message and begin it again with f. */
void dtlsmsg_replace(dtlsmsg* m, const dtlsmsg_frag* f);

/* Drop everything held; seq is next. */
void dtlsmsg_seek(dtlsmsg* m, u32 seq);

/* View the next message if it is complete; valid until the next add. */
int dtlsmsg_ready(const dtlsmsg* m, dtlsmsg_whole* out);

/* Free the next message's slot: done 1 moves on to the following
 * message_seq, 0 keeps waiting for this one. */
void dtlsmsg_pop(dtlsmsg* m, int done);

/* 1 when nothing is held. */
int dtlsmsg_empty(const dtlsmsg* m);

#endif
