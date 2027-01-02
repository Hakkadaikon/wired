#ifndef WEBRTC_SCTP_SCTP_CONST_IMPL_H
#define WEBRTC_SCTP_SCTP_CONST_IMPL_H

/* Internal to sctp: numbers of the RFCs and of our limits. */

/* Chunk types (RFC 9260 3.2, RFC 3758 3.2, RFC 4820 3, RFC 6525 3.1,
 * RFC 8260 5). */
enum {
  SCTP_C_DATA       = 0,
  SCTP_C_INIT       = 1,
  SCTP_C_INIT_ACK   = 2,
  SCTP_C_SACK       = 3,
  SCTP_C_HB         = 4,
  SCTP_C_HB_ACK     = 5,
  SCTP_C_ABORT      = 6,
  SCTP_C_SHUTDOWN   = 7,
  SCTP_C_SHUT_ACK   = 8,
  SCTP_C_ERROR      = 9,
  SCTP_C_COOKIE     = 10,
  SCTP_C_COOKIE_ACK = 11,
  SCTP_C_SHUT_DONE  = 14,
  SCTP_C_IDATA      = 64,
  SCTP_C_RECONFIG   = 130,
  SCTP_C_PAD        = 132,
  SCTP_C_FWD_TSN    = 192,
  SCTP_C_IFWD_TSN   = 194,
};

/* Error causes, 3.3.10. */
enum {
  SCTP_E_STREAM       = 1,
  SCTP_E_MISSING      = 2,
  SCTP_E_STALE        = 3,
  SCTP_E_RESOURCE     = 4,
  SCTP_E_ADDRESS      = 5,
  SCTP_E_CHUNK_TYPE   = 6,
  SCTP_E_INVALID      = 7,
  SCTP_E_PARAMS       = 8,
  SCTP_E_NO_DATA      = 9,
  SCTP_E_COOKIE_LATE  = 10,
  SCTP_E_USER         = 12,
  SCTP_E_PROTOCOL     = 13,
  SCTP_E_ON_ABORT     = 0x100, /* or'ed: in an ABORT, not an ERROR */
  SCTP_E_ON_ABORT_TAG = 0x300, /* the same with the T bit */
};

/* DATA flags, 3.3.1, and the T bit of ABORT and SHUTDOWN COMPLETE. */
#define SCTP_F_END 1
#define SCTP_F_BEGIN 2
#define SCTP_F_UNORD 4
#define SCTP_F_NOW 8
#define SCTP_F_T 1

#define SCTP_HDR 12 /* common header */
#define SCTP_DATA_HDR 16
#define SCTP_IDATA_HDR 20
#define SCTP_SACK_LEN 16 /* without gaps */

/* Room other control chunks leave for the SACK: one packet carries every
 * control chunk sent in answer to a packet (12.4). */
#define SCTP_SACK_ROOM 64

/* RFC 9260 16, in ms. Path.Max.Retrans is Association.Max.Retrans: there
 * is one path (RFC 8261 6.1). */
#define SCTP_RTO_INITIAL 1000
#define SCTP_RTO_MIN 1000
#define SCTP_RTO_MAX 60000
#define SCTP_MAX_BURST 4
#define SCTP_COOKIE_LIFE 60000
#define SCTP_KEY_LIFE 3600000
#define SCTP_MAX_RETRANS 10
#define SCTP_MAX_INIT 8
#define SCTP_HB_INTERVAL 30000
#define SCTP_SACK_DELAY 200

/* A FORWARD TSN goes at most this far past the cumulative TSN: more than
 * the window has bytes, and each skipped TSN had at least one. As many of
 * them as the largest DTLS record holds stay within SCTP_RX_AGE. */
#define SCTP_FWD_MAX (1u << 18)
/* How far behind the cumulative TSN a held message may fall. */
#define SCTP_RX_AGE (1u << 30)

/* What the peer may have us do costs more than its bytes show. So there is a
 * limit in each span of this many ms. */
#define SCTP_QUOTA_SPAN 100
/* Reset requests carried out; what comes on top is answered "in progress",
 * so the peer repeats it. One costs up to a walk of the receive store per
 * stream. */
#define SCTP_RST_BURST 16
/* Entries of FORWARD TSN chunks, times the chunks held and streams in use
 * that each walks over: with both tables full, 2000 entries. A chunk on top
 * is as good as lost. */
#define SCTP_FWD_BURST (1u << 21)
/* Chunks that take the place of a later one in the full receive store. Each
 * walks over the store. Who keeps to our window hardly causes any. */
#define SCTP_EVICT_BURST 512

#define SCTP_STREAM_MAX 65535 /* OS and MIS: RFC 8831 6.2 */

/* RFC 8899 5.1, in ms: PROBE_TIMER longer than 15 seconds, and the
 * PMTU_RAISE_TIMER. */
#define SCTP_PM_PROBE_MS 16000
#define SCTP_PM_RAISE_MS 600000
#define SCTP_PM_PROBES 3 /* MAX_PROBES */

/* RFC 8899 5.2. */
enum {
  SCTP_PM_OFF, /* DISABLED */
  SCTP_PM_BASE,
  SCTP_PM_SEARCH,
  SCTP_PM_DONE,
  SCTP_PM_ERROR,
};

/* Weight of a stream without one: "normal" (RFC 8831 6.4). */
#define SCTP_WEIGHT 256
/* Virtual time of a byte at weight 1. */
#define SCTP_VT_SCALE 65536

/* An Incoming SSN Reset Request not yet answered with our own request: for
 * the streams it lists, or for all. */
enum { SCTP_ASK_NONE, SCTP_ASK_SOME, SCTP_ASK_ALL };

enum { SCTP_SACK_NONE, SCTP_SACK_LATER, SCTP_SACK_NOW };

enum {
  SCTP_TX_QUEUED, /* never sent, no TSN */
  SCTP_TX_FLIGHT,
  SCTP_TX_RTX,       /* marked for retransmission */
  SCTP_TX_ACKED,     /* by a Gap Ack Block */
  SCTP_TX_ABANDONED, /* has a TSN: FORWARD TSN skips it */
};

#define SCTP_ST_RST_WANT 1 /* reset our side once it is drained */
#define SCTP_ST_RST_SENT 2 /* in the request in flight */
#define SCTP_ST_DEFER 4    /* the peer's reset waits for its TSN */
#define SCTP_ST_IN 8       /* ordered data came since the last reset */
#define SCTP_ST_PART 16    /* a message is under partial delivery */
#define SCTP_ST_ASKED 32   /* in the request of the peer under way */
#define SCTP_ST_AGAIN 64   /* in use anew since RST_SENT: sctp_reset_anew */

/* Checksum of the packet under construction (RFC 9653 5.2). */
enum { SCTP_SUM_AUTO, SCTP_SUM_CRC };

#define SCTP_IN(st) (1u << (st))
#define SCTP_IN_SETUP (SCTP_IN(SCTP_COOKIE_WAIT) | SCTP_IN(SCTP_COOKIE_ECHOED))
/* May send DATA (6), and so handles SACK, RE-CONFIG and heartbeats. */
#define SCTP_IN_SENDS                                       \
  (SCTP_IN(SCTP_ESTABLISHED) | SCTP_IN(SCTP_SHUT_PENDING) | \
   SCTP_IN(SCTP_SHUT_RECEIVED))
#define SCTP_IN_TAKES                                       \
  (SCTP_IN(SCTP_ESTABLISHED) | SCTP_IN(SCTP_SHUT_PENDING) | \
   SCTP_IN(SCTP_SHUT_SENT))

#define SCTP_IN_ANY 0xfeu /* all but closed */
#define SCTP_IN_ANY_UP (SCTP_IN_ANY & ~SCTP_IN_SETUP)

/* sctp_cookie.c: the State Cookie (5.1.3): these words, then a MAC. */
enum {
  SCTP_CK_AT_HI,
  SCTP_CK_AT_LO,
  SCTP_CK_LIFE,
  SCTP_CK_MY_TAG,
  SCTP_CK_PEER_TAG,
  SCTP_CK_MY_TSN,
  SCTP_CK_PEER_TSN,
  SCTP_CK_RWND,
  SCTP_CK_TIE_MY,
  SCTP_CK_TIE_PEER,
  SCTP_CK_PORTS,
  SCTP_CK_STREAMS,
  SCTP_CK_EXT, /* SCTP_X_* of the peer */
  SCTP_CK_WORDS,
};
#define SCTP_X_FWD 1
#define SCTP_X_RST 2
#define SCTP_X_ZERO 4
#define SCTP_X_IDATA 8
#define SCTP_X_IFWD 16
#define SCTP_CK_BODY ((usz)4 * SCTP_CK_WORDS)
#define SCTP_COOKIE_LEN (SCTP_CK_BODY + 32)

/* Result codes, RFC 6525 4.4. */
enum {
  SCTP_R_NOTHING,
  SCTP_R_DONE,
  SCTP_R_DENIED,
  SCTP_R_WRONG_SSN,
  SCTP_R_BUSY,
  SCTP_R_BAD_SEQ,
  SCTP_R_PROGRESS,
  SCTP_R_SILENT, /* ours: our request in the same packet is the answer */
};

#endif
