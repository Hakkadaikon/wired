#ifndef WEBRTC_SCTP_SCTP_H
#define WEBRTC_SCTP_SCTP_H

#include "common/bytes/span/span.h"

/**
 * @file
 * SCTP (RFC 9260) for WebRTC data channels: one single-homed association
 * over one DTLS connection (RFC 8261), with partial reliability (RFC 3758,
 * RFC 7496), stream reset (RFC 6525) and zero checksums (RFC 9653).
 *
 * Sans-I/O: the caller hands in packets and the clock, packets go out
 * through sctp_io.send. Everything lives in the sctp struct. Callbacks may
 * call sctp_send, sctp_reset_out, sctp_shutdown and sctp_abort on the same
 * association (the packets leave once the outer call is done); they must
 * not free or re-initialize it.
 *
 * Not done: message interleaving (RFC 8260) and path MTU discovery (the
 * safe fixed size of RFC 8261 5 instead).
 */

/** Largest packet sent. RFC 8831 5 caps the IPv4 path at 1200 bytes: less
 * 28 of IP and UDP and 37 of a DTLS 1.2 GCM record (1.3 needs fewer). A
 * multiple of 4, as chunks are. */
#define SCTP_MTU 1132

/** Largest message taken or sent: the max-message-size to announce
 * (RFC 8841 6.1), which is also what a peer assumes without one. */
#define SCTP_MSG_MAX 65536

/** Receive store: what waits for a gap to fill or a message to complete,
 * in blocks. Each block counts for SCTP_RX_CREDIT bytes of the advertised
 * window (full-size chunks fill at least that much of every block), so
 * the peer sees 160000 bytes: one message of the largest size in
 * reassembly and 94 KB in flight on top, 12 Mbit/s at 100 ms. */
#define SCTP_RX_BLOCKS 800
#define SCTP_RX_BLOCK 256  /**< bytes of one block */
#define SCTP_RX_CREDIT 200 /**< window bytes one free block counts for */
/** Window advertised with every block free. */
#define SCTP_RWND (SCTP_RX_BLOCKS * SCTP_RX_CREDIT)

/** TSNs past the cumulative one that are tracked (a power of two). */
#define SCTP_RX_TSNS 4096

/** Send store: bytes not yet cumulatively acknowledged, and their chunks
 * (powers of two). Two of the largest messages; 16 peers then cost
 * about 7.5 MB of associations in all. */
#define SCTP_TX_BYTES 131072
#define SCTP_TX_CHUNKS 1024 /**< chunks the send store holds */

/** Streams with state (a next SSN other than 0, queued data, a reset). All
 * 65535 may be used, this many at once. */
#define SCTP_STREAMS 256

/** Association state, RFC 9260 4. */
enum {
  SCTP_CLOSED,
  SCTP_COOKIE_WAIT,
  SCTP_COOKIE_ECHOED,
  SCTP_ESTABLISHED,
  SCTP_SHUT_PENDING,
  SCTP_SHUT_SENT,
  SCTP_SHUT_RECEIVED,
  SCTP_SHUT_ACK_SENT,
};

/** Why an association ended (sctp_io.on_down). */
enum {
  SCTP_DOWN_SHUTDOWN, /**< graceful, all data delivered */
  SCTP_DOWN_ABORT,    /**< the peer sent ABORT */
  SCTP_DOWN_TIMEOUT,  /**< the peer stopped answering */
  SCTP_DOWN_ERROR,    /**< ABORT sent here: peer broke the protocol */
  SCTP_DOWN_LOCAL,    /**< sctp_abort */
  SCTP_DOWN_RESTART,  /**< the peer restarted: on_up follows */
};

/** The caller's side; every member must be set. */
typedef struct {
  void* ctx; /**< handed to each callback */
  /** One packet of at most SCTP_MTU bytes, for one DTLS record. */
  void (*send)(void* ctx, wired_span pkt);
  /** One message; the bytes are gone when the callback returns. */
  void (*on_msg)(void* ctx, u16 sid, u32 ppid, wired_span msg);
  /** The peer reset its outgoing stream sid: its SSNs start over. */
  void (*on_reset)(void* ctx, u16 sid);
  void (*on_up)(void* ctx);            /**< data may be sent */
  void (*on_down)(void* ctx, int why); /**< SCTP_DOWN_* */
} sctp_io;

/** Ports and limits, from the two session descriptions. */
typedef struct {
  u16 local_port;  /**< our sctp-port, never 0 */
  u16 remote_port; /**< the peer's sctp-port */
  u32 max_msg;     /**< the peer's max-message-size; 0 = no limit */
  int zero_csum;   /**< RFC 9653: the lower layer is DTLS */
} sctp_cfg;

/** Partial reliability of a message. */
enum {
  SCTP_PR_NONE, /**< reliable */
  SCTP_PR_RTX,  /**< at most pr_value retransmissions (RFC 7496 3.1) */
  SCTP_PR_TTL,  /**< at most pr_value ms (RFC 3758 4.1) */
};

/** How sctp_send sends one message. */
typedef struct {
  u16 sid;       /**< stream, below the count agreed with the peer */
  u32 ppid;      /**< payload protocol, handed to the receiver as it is */
  int unordered; /**< 1: may be delivered out of order */
  u16 pr_kind;   /**< SCTP_PR_* */
  u32 pr_value;  /**< retransmissions or ms, as pr_kind says */
} sctp_sendopt;

/** Internal: a chunk held for reassembly or ordering. */
typedef struct {
  u32 tsn;  /**< its place in the receive queue */
  u32 ppid; /**< of the message, for on_msg */
  u16 sid;  /**< stream it came on */
  u16 ssn;  /**< the message's number in its stream */
  u16 len;  /**< bytes of data */
  u16 blk;  /**< first block */
  u8  fl;   /**< DATA flags */
} sctp_rxent;

/** Internal: a chunk to send or awaiting acknowledgment. */
typedef struct {
  u64 expire; /**< when it is given up, for SCTP_PR_TTL */
  u32 limit;  /**< most retransmissions, for SCTP_PR_RTX */
  u32 tsn;    /**< valid once sent */
  u32 off;    /**< into tx_data, free running */
  u32 ppid;   /**< of its message */
  u16 sid;    /**< stream it goes out on */
  u16 ssn;    /**< the message's number in its stream, once sent */
  u16 len;    /**< bytes of data */
  u16 nsent;  /**< transmissions so far */
  u8  fl;     /**< DATA flags */
  u8  st;     /**< SCTP_TX_* */
  u8  pr;     /**< SCTP_PR_* */
  u8  miss;   /**< miss indications, 7.2.4 */
  u8  fast;   /**< was fast retransmitted once */
} sctp_txent;

/** Internal: a stream with state. */
typedef struct {
  u16 sid;  /**< stream identifier, of both directions */
  u16 in;   /**< next SSN to deliver */
  u16 out;  /**< next SSN to assign */
  u16 pend; /**< messages queued whose last chunk was never sent */
  u8  fl;   /**< SCTP_ST_* */
} sctp_stream;

/** Internal: the timers, one deadline each. */
enum {
  SCTP_T1,     /* INIT, COOKIE ECHO */
  SCTP_T2,     /* SHUTDOWN, SHUTDOWN ACK */
  SCTP_T3,     /* DATA */
  SCTP_TRST,   /* RE-CONFIG */
  SCTP_TSACK,  /* delayed acknowledgment */
  SCTP_THB,    /* send a HEARTBEAT */
  SCTP_THBACK, /* its answer is late */
  SCTP_TIMERS,
};

/** One association. Opaque; about 470 KB. */
typedef struct {
  sctp_cfg cfg;             /**< as given to sctp_init */
  u8       key[32];         /**< State Cookie MAC */
  u64      key_at;          /**< when key was last replaced */
  int      state;           /**< SCTP_CLOSED .. SCTP_SHUT_ACK_SENT */
  int      busy;            /**< inside an API call: callbacks only queue */
  int      aborting;        /**< sctp_abort was called: done at its end */
  int      accept0;         /**< we declared zero checksums acceptable */
  int      peer0;           /**< the peer did, and we may send them */
  int      peer_fwd;        /**< the peer takes FORWARD TSN */
  int      peer_rst;        /**< the peer takes RE-CONFIG */
  u32      my_tag;          /**< Verification Tag of packets to us */
  u32      peer_tag;        /**< the one we send with, 0 = not known yet */
  u32      tie[2];          /**< random Tie-Tags (5.2.2), put in our cookies */
  u32      my_itsn;         /**< our Initial TSN */
  u16      out_streams;     /**< streams we may send on */
  u16      in_streams;      /**< streams the peer may send on */
  u64      tm[SCTP_TIMERS]; /**< deadline, 0 = off */
  u32      errors;          /**< transmissions unanswered in a row (8.1, T1) */
  u8       cookie[SCTP_MTU - 16]; /**< the peer's State Cookie, to echo */
  u16      cookie_len;            /**< bytes of cookie */
  /* round trip, 6.3.1: srtt scaled by 8, rttvar by 4. */
  u64 srtt8;   /**< smoothed RTT in ms, 0 = no sample yet */
  u64 rttvar4; /**< RTT variation in ms */
  u64 rto;     /**< retransmission timeout in ms */
  u64 rtt_at;  /**< when rtt_tsn was sent, 0 = no measurement running */
  u32 rtt_tsn; /**< chunk whose acknowledgment is timed */
  u8  hb[16];  /**< nonce and time of the HEARTBEAT in flight */
  /* receive */
  u32 rx_cum;                    /**< highest TSN received in sequence */
  u32 rx_hi;                     /**< highest received */
  u64 rx_map[SCTP_RX_TSNS / 64]; /**< bit per TSN past rx_cum: received */
  u32 dup[16];                   /**< TSNs that came again, for the SACK */
  u16 ndup;                      /**< entries of dup */
  u16 rx_pkts;                   /**< with DATA, not yet acknowledged */
  int sack;                      /**< SCTP_SACK_* */
  int rx_any;                    /**< the first DATA was acknowledged */
  u32 rx_adv;                    /**< window last advertised */
  u16 rx_n;                      /**< entries of rxq */
  u16 rx_nfree;                  /**< free blocks */
  u16 rx_free;                   /**< first free block */
  /** Block after this one, in its chunk or the free list. */
  u16        rx_next[SCTP_RX_BLOCKS];
  sctp_rxent rxq[SCTP_RX_BLOCKS];                   /**< by TSN */
  u8         rx_blk[SCTP_RX_BLOCKS][SCTP_RX_BLOCK]; /**< the blocks */
  u8         rx_msg[SCTP_MSG_MAX]; /**< the message being delivered */
  /* send; una, nxt and end count chunks since the start */
  u32 tx_una;        /**< oldest chunk not cumulatively acknowledged */
  u32 tx_nxt;        /**< first never sent */
  u32 tx_end;        /**< one past the last queued */
  u32 tx_head;       /**< bytes ever queued: where the next go */
  u32 tx_tail;       /**< bytes ever freed */
  u32 tx_tsn;        /**< next to assign */
  u32 tx_cum;        /**< Cumulative TSN Ack Point */
  u32 tx_adv;        /**< Advanced.Peer.Ack.Point */
  u64 fwd_at;        /**< last FORWARD TSN */
  int fwd_due;       /**< send a FORWARD TSN */
  u32 flight;        /**< chunk bytes outstanding */
  u32 nrtx;          /**< chunks marked for retransmission */
  u32 rwnd;          /**< what the peer's window still takes */
  u32 cwnd;          /**< congestion window in bytes */
  u32 ssthresh;      /**< slow start up to this cwnd */
  u32 pba;           /**< partial_bytes_acked */
  int recovery;      /**< in Fast Recovery, 7.2.4 */
  u32 recovery_exit; /**< it ends when this TSN is acknowledged */
  int fast_now;      /**< one packet regardless of cwnd */
  int after_to;      /**< one packet until an ack: 7.2.3 */
  int probe;         /**< one chunk regardless of rwnd */
  int t3_again;      /**< restart T3 */
  u64 last_tx;       /**< when DATA was last sent, 0 = never */
  /** The chunks, number i at i % SCTP_TX_CHUNKS. */
  sctp_txent txq[SCTP_TX_CHUNKS];
  u8         tx_data[SCTP_TX_BYTES]; /**< their bytes, a ring */
  /* streams */
  sctp_stream strm[SCTP_STREAMS]; /**< entries, idle ones are reused */
  u16         nstrm;              /**< entries of strm ever used */
  u32         rst_seq;            /**< our next request */
  int         rst_sent;           /**< request rst_seq - 1 is in flight */
  int         rst_waiting;        /**< answered "in progress" */
  int         rst_due;            /**< (re)send it */
  u32         rst_last;           /**< its Last Assigned TSN */
  u32         rst_ack;            /**< its Response Sequence Number */
  u32         rst_peer;           /**< the peer's next request */
  u32         rst_res[2]; /**< our answers to its last two, by seq % 2 */
  u64         rst_from;   /**< start of the span rst_n counts in */
  u32         rst_n;      /**< requests of the peer in it */
  int         defer;      /**< its reset waits for TSN defer_tsn */
  u32         defer_tsn;  /**< last TSN before that reset */
} sctp;

/**
 * Prepare an association in the closed state.
 *
 * @param s   association storage
 * @param cfg ports and limits, copied
 * @return 1, or 0 when no random key could be drawn
 */
int sctp_init(sctp* s, const sctp_cfg* cfg);

/** Send INIT. Both sides do once DTLS is up (RFC 8841 9.3); the collision
 * ends in one association. Does nothing unless closed. */
void sctp_connect(sctp* s, u64 now_ms, const sctp_io* io);

/** Process one packet: the payload of one DTLS record. */
void sctp_on_packet(sctp* s, u64 now_ms, wired_span pkt, const sctp_io* io);

/** Run the timers; call at least every 50 ms or so. */
void sctp_tick(sctp* s, u64 now_ms, const sctp_io* io);

/**
 * Queue one message and send what the windows allow.
 *
 * @param s      association
 * @param now_ms clock
 * @param o      stream, PPID and reliability
 * @param msg    1 to SCTP_MSG_MAX bytes, copied
 * @param io     callbacks
 * @return 1, or 0 when nothing was queued: not established, no such stream,
 *         a reset of the stream is under way, no room, or a bad size
 */
int sctp_send(
    sctp*               s,
    u64                 now_ms,
    const sctp_sendopt* o,
    wired_span          msg,
    const sctp_io*      io);

/** Reset our outgoing stream sid once what is queued on it was sent
 * (RFC 6525). 0 when not established or the peer cannot. */
int sctp_reset_out(sctp* s, u64 now_ms, u16 sid, const sctp_io* io);

/** 1 while a reset of our outgoing stream sid is not answered yet. */
int sctp_resetting(const sctp* s, u16 sid);

/** SCTP_CLOSED .. SCTP_SHUT_ACK_SENT. */
int sctp_state(const sctp* s);

/** Close once all data is delivered; nothing more can be sent. */
void sctp_shutdown(sctp* s, u64 now_ms, const sctp_io* io);

/** Send ABORT and close. */
void sctp_abort(sctp* s, u64 now_ms, const sctp_io* io);

/** The network path changed: congestion control starts over
 * (RFC 8261 6.1). */
void sctp_path_changed(sctp* s);

#endif
