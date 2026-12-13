#ifndef TLS_HANDSHAKE_ROLES_TCPCLIENT_TLSC_H
#define TLS_HANDSHAKE_ROLES_TCPCLIENT_TLSC_H

/* RFC 9846: a TLS 1.3 client over a byte stream (TCP), pure (no I/O): the
 * caller moves bytes between the socket and tlsc_room / the out buffers.
 * TLS_AES_128_GCM_SHA256 and x25519 only; a HelloRetryRequest and a TLS
 * 1.2 ServerHello end the connection (shortcut: add them if a real server
 * needs them). A CertificateRequest in the handshake is answered with an
 * empty Certificate: the client stays anonymous and never sends a
 * certificate (RFC 9846 4.5.1.2); after the handshake it ends the
 * connection (4.7.2). NewSessionTicket is ignored, a middlebox
 * ChangeCipherSpec before the server Finished is dropped. A KeyUpdate is
 * followed and, when it asks, answered; the client never starts one (RFC
 * 9846 4.7.3). The server's close_notify ends the stream and is answered
 * with one; tlsc_close sends it first (RFC 9846 6.1; user_canceled is
 * never sent). A protocol error the peer makes is answered with one
 * fatal alert; a received alert is not answered (RFC 9846 6.2). */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "crypto/pki/trust/castore/castore.h"
#include "tls/handshake/core/tls/alpn.h"
#include "tls/handshake/core/tls/cert.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/record/tlsrec.h"

/* tlsc_take / tlsc state: negative values are final errors */
#define TLSC_ERR_CERT (-2) /* chain, host name or CertificateVerify */
#define TLSC_ERR (-1)      /* any other protocol or framing failure */
#define TLSC_HANDSHAKE 0   /* handshake in progress */
#define TLSC_OPEN 1        /* handshake done: application data flows */
#define TLSC_CLOSED 2      /* the server's close_notify arrived */

/* RFC 1035 2.3.4: the longest host name */
#define TLSC_HOST_MAX 253
/* One whole record: tlsc_room never offers more than this. */
#define TLSC_RX_CAP (TLSREC_HDR + TLSREC_CT_MAX)
/* The server's handshake flight (ServerHello through Finished) is kept
 * whole until the Finished: the CertificateVerify needs the leaf it
 * views. Sized for the longest chain tls_cert_chain walks
 * (TLS_CERT_CHAIN_MAX certificates) of up to 8 KiB each (a web leaf with
 * many SANs runs 2-6 KiB; RSA-4096 intermediates ~1.5 KiB), plus 4 KiB
 * for the other messages and the per-entry framing. A longer flight
 * fails (TLSC_ERR) rather than overflowing. */
#define TLSC_MSGBUF_CAP (TLS_CERT_CHAIN_MAX * 8192 + 4096)

/** What tlsc_start needs: trust anchors, the host (SNI and the RFC 9525
 * name check; copied) and the time for validity (YYYYMMDDHHMMSS, e.g.
 * clock_ymdhms(); 0 is refused). views: alpn=caller */
typedef struct {
  const castore* trust; /**< trust anchors */
  wired_span     host;  /**< server host name */
  u64            now;   /**< YYYYMMDDHHMMSS */
  /** RFC 7301 3.1: the ProtocolNameList body to offer (length-prefixed
   * names, each <= TLS_ALPN_LIST_MAX total); empty offers the default
   * "http/1.1". */
  wired_span alpn;
} tlsc_cfg;

/** One client connection, about 103 KiB (rx and msg): keep it in static
 * or slot storage, never on the stack. views: trust=caller, leaf=own */
typedef struct {
  int            state;               /**< TLSC_* */
  u8             stage;               /**< next handshake message expected */
  u8             chain_tries;         /**< path validations run on the chain */
  const castore* trust;               /**< tlsc_cfg trust */
  u64            now;                 /**< tlsc_cfg now */
  usz            host_n;              /**< bytes in host */
  u8             host[TLSC_HOST_MAX]; /**< copied host name */
  u8             priv[32];            /**< x25519 private key */
  transcript     tr;                  /**< handshake transcript hash */
  u8             hs[32];              /**< Handshake Secret */
  u8             c_hs[32];            /**< client_handshake_traffic_secret */
  u8             s_hs[32];            /**< server_handshake_traffic_secret */
  tlsrec_dir     rd;                  /**< server -> client */
  tlsrec_dir     wr;                  /**< client -> server */
  wired_span     leaf;            /**< the end-entity certificate, inside msg */
  usz            rx_n;            /**< bytes in rx */
  usz            msg_n;           /**< bytes in msg */
  usz            msg_off;         /**< next unprocessed message in msg */
  u8             rx[TLSC_RX_CAP]; /**< one record being received */
  u8             msg[TLSC_MSGBUF_CAP]; /**< handshake reassembly */
  /** A warning user_canceled arrived after the handshake (RFC 9846 6.1). */
  u8 user_canceled;
  /** AlertDescription to send on abort; 0 sends nothing (RFC 9846 6.2). */
  u8 alert;
  /** An alert was sent or given up: the write side is closed (RFC 9846
   * 6.1 / 6.2). */
  u8 wr_shut;
  /** The current client application_traffic_secret_N (RFC 9846 7.2):
   * replaced in place by every write-key update, wiped by the owner
   * (https_end). */
  u8 c_ap[32];
  /** The current server application_traffic_secret_N, likewise. */
  u8 s_ap[32];
  /** Write-key updates made so far (RFC 9846 4.7.3: at most 2^48-1). */
  u64 wr_epoch;
  /** The server sent a CertificateRequest (RFC 9846 4.4.2): the client
   * flight starts with an empty Certificate (4.5.1.2). */
  u8 cert_req;
  /** Bytes in alpn_off. */
  u8 alpn_off_n;
  /** RFC 7301 3.1: the ProtocolNameList body offered (tlsc_cfg.alpn,
   * resolved to the default when empty), copied for tlsc_on_ee to check
   * the server's reply against. */
  u8 alpn_off[TLS_ALPN_LIST_MAX];
  /** Bytes in alpn_sel. */
  u8 alpn_sel_n;
  /** The server-selected protocol name (no length byte); empty until
   * EncryptedExtensions accepts one. */
  u8 alpn_sel[TLS_ALPN_LIST_MAX];
} tlsc;

/* Start a connection: the random and the x25519 key come from the
 * kernel RNG. Appends the ClientHello record to out. Returns 1, or 0 when
 * the host is empty or too long, cfg->now is 0, the RNG fails or out has
 * no room. */
int tlsc_start(tlsc* c, const tlsc_cfg* cfg, wired_obuf* out);

/* RFC 7301 3.1: the server-selected protocol, empty before
 * EncryptedExtensions accepts one. */
wired_span tlsc_alpn(const tlsc* c);

/* Where the next received bytes go (never empty while the state is not
 * final); report how many were written with tlsc_take. */
wired_mspan tlsc_room(tlsc* c);

/* Process n bytes just written into tlsc_room: records to send (the
 * client Finished, 58 bytes, after an empty Certificate, 30 bytes, when
 * the server asked for one; per KeyUpdate that asks for one the answer,
 * 27 bytes, and without room for it the connection fails, RFC 9846
 * 4.7.3; on an abort one alert, at most 24 bytes,
 * which the caller should still send before closing, RFC 9846 6.2; on
 * the server's close_notify our own, 24 bytes, unless tlsc_close sent it
 * or out has no room, RFC 9846 6.1) are appended to out, application
 * data to app; app needs TLSC_RX_CAP bytes of room (a record that does
 * not fit is a TLSC_ERR). Returns the state. */
int tlsc_take(tlsc* c, usz n, wired_obuf* out, wired_obuf* app);

/* Seal application data (<= TLSREC_PLAIN_MAX) into one record appended
 * to out. Returns its length, or 0 unless the state is TLSC_OPEN and the
 * write side is open (no tlsc_close yet) or when out has no room. */
usz tlsc_seal(tlsc* c, wired_span pt, wired_obuf* out);

/* RFC 9846 6.1: close the write side. Appends the alert {warning,
 * close_notify} sealed under the current write key (24 bytes) and sets
 * wr_shut. Returns the record length, or 0 (nothing written, wr_shut not
 * set, so a later call with room still sends it) unless the state is
 * TLSC_OPEN, the write side is still open, out has room and the seal is
 * not refused. The read side is untouched: tlsc_take keeps delivering
 * data until the server's close_notify. */
usz tlsc_close(tlsc* c, wired_obuf* out);

#endif
