#ifndef TLS_HANDSHAKE_ROLES_TCPSERVER_TLSS_H
#define TLS_HANDSHAKE_ROLES_TCPSERVER_TLSS_H

/* RFC 9846: a TLS 1.3 server over a byte stream (TCP), pure (no I/O), the
 * mirror of tlsc: the caller moves bytes between the socket and tlss_room
 * / the out buffers. The handshake is sdrv in TCP mode (sdrv_set_tcp):
 * TLS_AES_128_GCM_SHA256, x25519 or P-256 after a HelloRetryRequest, no
 * PSK and no client certificate. A non-empty legacy_session_id gets one
 * dummy ChangeCipherSpec after the first server handshake record (RFC
 * 9846 E.4); the client's are dropped until its Finished. Application
 * data may be sent once the server Finished is (0.5-RTT, RFC 9846 2). A
 * KeyUpdate is followed and, when it asks, answered (4.7.3); the server
 * starts one only before its write key reaches TLSREC_SEAL_LIMIT (5.5).
 * The client's close_notify closes the read side only:
 * the server keeps writing until tlss_close (6.1); a user_canceled after
 * the handshake is noted and reading goes on. A protocol error the client
 * makes gets one fatal alert, a received alert none (6.2). Early data
 * (0-RTT) is always declined; the client's 0-RTT records are skipped up
 * to TLSS_EARLY_SKIP_MAX bytes (4.3.10). */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "tls/handshake/core/sdrv/sdrv.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/record/tlsrec.h"

/* tlss_take / tlss state: negative values are final errors */
#define TLSS_ERR (-1)    /* protocol or framing failure */
#define TLSS_HANDSHAKE 0 /* handshake in progress */
#define TLSS_OPEN 1      /* client Finished verified: data flows */
#define TLSS_CLOSED 2    /* the client's close_notify arrived */

/* One whole record: tlss_room never offers more than the rest of it. */
#define TLSS_RX_CAP (TLSREC_HDR + TLSREC_CT_MAX)
/* Handshake reassembly: the largest client message is the ClientHello
 * (Chrome's with an X25519MLKEM768 share is about 1.8 KiB); one full
 * record of plaintext bounds it. A longer message fails (internal_error)
 * rather than overflowing. */
#define TLSS_MSG_CAP TLSREC_PLAIN_MAX
/* RFC 9846 4.3.10: the 0-RTT bytes (whole records) skipped after early
 * data is declined; more is bad_record_mac (unexpected_message after a
 * HelloRetryRequest). tlss issues no ticket, so the client's
 * max_early_data_size came from another server: 16384 is the common
 * OpenSSL/BoringSSL setting, and four full records (4 x 16640) cover it
 * with the record overhead and headroom. */
#define TLSS_EARLY_SKIP_MAX ((usz)4 * TLSS_RX_CAP)

/** What tlss_init needs. views: alpns=caller,
 * alpn_absent=caller, keylog_path=caller */
typedef struct {
  /** Certificate chain and signing key (the x25519 members are ignored:
   * the ECDHE key comes from the seed). */
  const sdrv_init_in* id;
  /** Space-separated ALPN ids to select, in server order. */
  const char* alpns;
  /** The id assumed for a ClientHello without ALPN, or 0 for alert 120. */
  const char* alpn_absent;
  /** NSS key log file, or 0 for none. */
  const char* keylog_path;
} tlss_cfg;

/** One server connection, about 70 KiB: keep it in static or slot
 * storage, never on the stack. views: keylog_path=caller */
typedef struct {
  int state;      /**< TLSS_* */
  u8  stage;      /**< next client handshake message expected */
  u8  alert;      /**< AlertDescription to send; 0 none */
  u8  last_alert; /**< last AlertDescription received */
  u8  wr_shut;    /**< an alert was sent: write side closed */
  u8  ccs_sent;   /**< the dummy ChangeCipherSpec went out */
  /** The current ClientHello offered early_data: its 0-RTT records are
   * skipped (RFC 9846 4.3.10) until one opens. */
  u8 early;
  /** A KeyUpdate answer went out since our last application data: one
   * answer per burst of requests (RFC 9846 4.7.3). */
  u8 ku_answered;
  /** Bytes of 0-RTT records skipped so far (TLSS_EARLY_SKIP_MAX). */
  usz         early_skipped;
  u8          srv_random[32];      /**< ServerHello.random */
  u8          cli_random[32];      /**< ClientHello.random (key log) */
  u8          c_hs[32];            /**< client_handshake_traffic_secret */
  u8          c_ap[32];            /**< client application_traffic_secret_N */
  u8          s_ap[32];            /**< server application_traffic_secret_N */
  transcript  tr;                  /**< handshake transcript hash */
  tlsrec_dir  rd;                  /**< client -> server */
  tlsrec_dir  wr;                  /**< server -> client */
  const char* keylog_path;         /**< tlss_cfg keylog_path */
  usz         rx_len;              /**< bytes in rx */
  usz         msg_n;               /**< bytes in msg */
  usz         msg_off;             /**< next unprocessed message in msg */
  u8          rx[TLSS_RX_CAP];     /**< the record being received */
  u8          msg[TLSS_MSG_CAP];   /**< handshake reassembly */
  u8          fl[SDRV_FLIGHT_MAX]; /**< server flight scratch */
  sdrv        drv;                 /**< handshake driver, TCP mode */
} tlss;

/* tlss_init_seeded with 64 bytes from the kernel RNG; state TLSS_ERR when
 * the RNG fails. */
void tlss_init(tlss* t, const tlss_cfg* cfg);

/* Where the next received bytes go: the rest of the record header, then
 * the rest of the record it declares (its length is checked first), so
 * at most one record per tlss_take. Empty once the state is final. */
wired_mspan tlss_room(tlss* t);

/* Process n bytes just written into tlss_room: records to send (the
 * server flight, a KeyUpdate answer, one fatal alert) are appended to out,
 * application data to app (it needs TLSREC_PLAIN_MAX bytes of room). Returns
 * the state. */
int tlss_take(tlss* t, usz n, wired_obuf* out, wired_obuf* app);

/* 1 while tlss_seal may write: the server Finished is sent (0.5-RTT data
 * may follow it, RFC 9846 2), no alert or tlss_close closed the write
 * side and no error ended the connection. */
int tlss_can_send(const tlss* t);

/* Seal application data (<= TLSREC_PLAIN_MAX) into one record appended to
 * out, allowed once the server Finished is sent, while the write side is
 * open and no error ended the connection (the client's close_notify does
 * not stop it). When the record would reach TLSREC_SEAL_LIMIT, a KeyUpdate
 * goes first and the data under the next key (RFC 9846 5.5). Returns the
 * bytes appended (that KeyUpdate included), or 0 (nothing written). */
usz tlss_seal(tlss* t, wired_span pt, wired_obuf* out);

/* RFC 9846 6.1: append close_notify under the write key and close the
 * write side; the read side stays open. Also the answer to the client's
 * close_notify, which tlss_take does not send by itself. Returns the
 * record length, or 0 before the server Finished, after an alert, after
 * an earlier tlss_close or without room. */
usz tlss_close(tlss* t, wired_obuf* out);

/* RFC 9846 6.2: end the connection with the fatal alert desc (plaintext
 * before the ServerHello, else under the write key). Returns the bytes
 * appended (0 once the state is final or without room). */
usz tlss_alert(tlss* t, u8 desc, wired_obuf* out);

/* RFC 7301 3.2: the selected protocol id (or the alpn_absent id), empty
 * before the ClientHello is accepted. */
wired_span tlss_alpn(const tlss* t);

/* The AlertDescription last received from the client (close_notify is
 * 0, as is none). */
u8 tlss_last_alert(const tlss* t);

#endif
