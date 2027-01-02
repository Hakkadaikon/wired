#ifndef TLS_DTLS_DTLSFL_H
#define TLS_DTLS_DTLSFL_H

#include "common/bytes/span/span.h"
#include "tls/dtls/dtlsack.h"

/* The flight this side sent last (RFC 9147 5.5, 5.7, 5.8; RFC 6347 4.2.3,
 * 4.2.4): its messages as built, their fixed cut into chunks (one chunk,
 * one record), which chunks the peer acknowledged, and the retransmission
 * timer. The bytes never change between transmissions. */

/* Every message of the longest flight: about 600 bytes plus the
 * certificate (a self-signed P-256 one has 300 to 500). */
#define DTLSFL_CAP 4096
#define DTLSFL_MSGS 8
/* Handshake bytes per record, so that one record with its header (12 +
 * DTLSREC_OVERHEAD) fits a 1200-byte datagram. */
#define DTLSFL_FRAG 1150
/* Records remembered for ACKs: seven messages sent four times. */
#define DTLSFL_SENT 32

/* RFC 9147 5.8.2: 400 ms for DTLS-SRTP, doubled up to 60 s. */
#define DTLSFL_RTO 400
#define DTLSFL_RTO_MAX 60000
/* Transmissions of one flight, whatever asked for them. The timer alone
 * makes as many before it gives up, after about 160 s. */
#define DTLSFL_ROUNDS 9

/** One message of the flight, or its ChangeCipherSpec. */
typedef struct {
  u32 at,    /**< where it starts in buf */
      len;   /**< its bytes; a handshake message has its 12-byte header */
  u64 epoch; /**< epoch to send it under */
  u8  type;  /**< content type */
} dtlsfl_item;

/** A record sent, so that an ACK of it finds its chunk. */
typedef struct {
  dtlsack_rn rn;    /**< record number it went out with */
  u32        chunk; /**< 1 + index, 0: unused */
} dtlsfl_sent;

/** One record to send: its bytes at the builder's buffer. */
typedef struct {
  u8  type;  /**< content type */
  u64 epoch; /**< epoch to send it under */
  usz n;     /**< bytes in the buffer */
} dtlsfl_chunk;

/** The flight. */
typedef struct {
  dtlsfl_item item[DTLSFL_MSGS]; /**< the messages, in the order sent */
  usz         n;                 /**< items in use */
  u32         used;              /**< bytes of buf taken */
  u32         seq;               /**< next message_seq */
  u32         acked;             /**< bit per chunk */
  int         live;              /**< may still be sent again */
  int         rounds;            /**< transmissions so far */
  u64         at;                /**< retransmission time; 0: no timer */
  u64         rto;               /**< present length of that timer in ms */
  dtlsfl_sent sent[DTLSFL_SENT]; /**< ring: which chunk a record carried */
  usz sent_n; /**< records noted; the next goes at sent_n % DTLSFL_SENT */
  u8  buf[DTLSFL_CAP]; /**< the items back to back */
} dtlsfl;

/* Forget the last flight and begin the next; message_seq runs on. */
void dtlsfl_begin(dtlsfl* f);

/* Room for one message written as TLS has it: type(1) length(3) body. */
wired_obuf dtlsfl_room(dtlsfl* f);

/* The message of tls_n bytes written in that room becomes the flight's
 * next one; returns it with its DTLS header. 0 length when full. */
wired_span dtlsfl_add(dtlsfl* f, usz tls_n, u64 epoch);

/* A ChangeCipherSpec: no handshake message, no message_seq. */
void dtlsfl_add_ccs(dtlsfl* f);

/* Chunk k as a record body in out; 0 past the last one. */
int dtlsfl_get(const dtlsfl* f, usz k, u8 out[], dtlsfl_chunk* c);

/* 1 when chunk k needs no transmission any more. */
int dtlsfl_acked(const dtlsfl* f, usz k);

void dtlsfl_note(dtlsfl* f, usz k, dtlsack_rn rn);

/* Mark the chunk record rn carried; 1 when that is news. */
int dtlsfl_ack(dtlsfl* f, dtlsack_rn rn);

/* 1 when every chunk is acknowledged. */
int dtlsfl_all_acked(const dtlsfl* f);

#endif
