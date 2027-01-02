#ifndef TLS_DTLS_DTLSFL_H
#define TLS_DTLS_DTLSFL_H

#include "common/bytes/span/span.h"
#include "tls/dtls/dtlsack.h"

/* The flight this side sent last (RFC 9147 5.5, 5.7, 5.8; RFC 6347 4.2.3,
 * 4.2.4): its messages as built, their cut into units, which units the
 * peer acknowledged, and the retransmission timer. A record carries two units
 * in a row, or one when several transmissions stayed without an answer. The
 * bytes never change between transmissions. */

/* Every message of the longest flight: about 600 bytes plus the
 * certificate (a self-signed P-256 one has 300 to 500). */
#define DTLSFL_CAP 4096
#define DTLSFL_MSGS 8
/* A datagram that every IPv4 path carries whole: 576 (RFC 791 3.1) less the
 * IP and UDP headers. */
#define DTLSFL_SMALL_MTU 548
/* Handshake bytes of a unit, so that one in a record of its own (12 +
 * DTLSREC_OVERHEAD) fits that; and of the two a record normally has. */
#define DTLSFL_UNIT 499
#define DTLSFL_FRAG (2 * DTLSFL_UNIT)
/* Transmissions without an answer before the records get smaller: the first
 * and the "2-3" retransmissions of RFC 9147 4.4, RFC 6347 4.1.1.1. */
#define DTLSFL_PATIENCE 3
/* Records remembered for ACKs: seven messages sent four times. */
#define DTLSFL_SENT 32

/* RFC 9147 5.8.2: 400 ms for DTLS-SRTP, doubled up to 60 s. */
#define DTLSFL_RTO 400
/* Least timer for a measured round trip: how often dtls_tick has to run. */
#define DTLSFL_RTO_MIN 100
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

/** A record sent, so that an ACK of it finds its units. */
typedef struct {
  dtlsack_rn rn;    /**< record number it went out with */
  u32        units; /**< bit per unit it carried, 0: unused */
} dtlsfl_sent;

/** One record to send (a chunk): its bytes at the builder's buffer. */
typedef struct {
  u8  type;  /**< content type */
  u64 epoch; /**< epoch to send it under */
  usz n;     /**< bytes in the buffer */
  usz units; /**< units it covers */
} dtlsfl_chunk;

/** The flight. */
typedef struct {
  dtlsfl_item item[DTLSFL_MSGS]; /**< the messages, in the order sent */
  usz         n;                 /**< items in use */
  u32         used;              /**< bytes of buf taken */
  u32         seq;               /**< next message_seq */
  u32         acked;             /**< bit per unit */
  int         live;              /**< may still be sent again */
  int         rounds;            /**< transmissions so far */
  int         small;             /**< one unit per record, from now on */
  int         fresh;   /**< the timer starts anew: no doubling at its end */
  u64         sent_ms; /**< when the first transmission left */
  u64         at;      /**< retransmission time; 0: no timer */
  u64         rto;     /**< length of that timer in ms, kept across flights */
  dtlsfl_sent sent[DTLSFL_SENT]; /**< ring: which units a record carried */
  usz sent_n; /**< records noted; the next goes at sent_n % DTLSFL_SENT */
  u8  buf[DTLSFL_CAP]; /**< the items back to back */
} dtlsfl;

/* Forget the last flight and begin the next; message_seq runs on, and so do
 * the timer and the record size. */
void dtlsfl_begin(dtlsfl* f);

/* Room for one message written as TLS has it: type(1) length(3) body. */
wired_obuf dtlsfl_room(dtlsfl* f);

/* The message of tls_n bytes written in that room becomes the flight's
 * next one; returns it with its DTLS header. 0 length when full. */
wired_span dtlsfl_add(dtlsfl* f, usz tls_n, u64 epoch);

/* A ChangeCipherSpec: no handshake message, no message_seq. */
void dtlsfl_add_ccs(dtlsfl* f);

/* A record body from unit k on in out; 0 past the last one. The next record
 * begins c->units further. */
int dtlsfl_get(const dtlsfl* f, usz k, u8 out[], dtlsfl_chunk* c);

/* 1 when the record from unit k needs no transmission any more. */
int dtlsfl_acked(const dtlsfl* f, usz k);

/* Record rn carried units units from k on. */
void dtlsfl_note(dtlsfl* f, usz k, usz units, dtlsack_rn rn);

/* Mark the units record rn carried; 1 when that is news. */
int dtlsfl_ack(dtlsfl* f, dtlsack_rn rn);

/* 1 when every unit is acknowledged. */
int dtlsfl_all_acked(const dtlsfl* f);

/* RFC 9147 5.8.2: the timer for a round trip time, 1.5 times it. */
u64 dtlsfl_timer(u64 rtt_ms);

/* On a new path (rtt_ms 0: unknown): due at once, with a timer as at first. */
void dtlsfl_restart(dtlsfl* f, u32 rtt_ms);

/* The timer ended: the length of the next one. */
void dtlsfl_backoff(dtlsfl* f);

/* The flight goes out at now_ms, for the first time or again. */
void dtlsfl_sending(dtlsfl* f, u64 now_ms);

/* All of it arrived: no more retransmissions. An answer to the only
 * transmission measures the round trip and sets the timer; one after a
 * repetition may belong to either, and the timer stays (Karn). */
void dtlsfl_answered(dtlsfl* f, u64 now_ms);

#endif
