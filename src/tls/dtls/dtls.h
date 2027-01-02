#ifndef TLS_DTLS_DTLS_H
#define TLS_DTLS_DTLS_H

#include "common/bytes/span/span.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "tls/dtls/dtlsack.h"
#include "tls/dtls/dtlsfl.h"
#include "tls/dtls/dtlsmsg.h"
#include "tls/dtls/dtlsrec.h"

/* DTLS server for WebRTC: DTLS 1.3 (RFC 9147) and 1.2 (RFC 6347) with
 * mutual P-256 certificates, the client's pinned by its SDP fingerprint
 * (RFC 8122), and DTLS-SRTP keys (RFC 5764). No I/O and no clock: the
 * caller passes datagrams and the time in, and sends what comes out.
 *
 * One dtls is one association. The caller feeds it only datagrams of the
 * ICE-selected address; no cookie is exchanged. Until the client has shown
 * that it receives what is sent there, no more than three times the
 * received bytes go out (RFC 9147 5.1). */

/* SRTP protection profiles (RFC 5764 4.1.2, RFC 7714 14.2). */
#define DTLS_SRTP_CM80 0x0001
#define DTLS_SRTP_GCM128 0x0007

#define DTLS_MTU 1200 /* largest datagram sent */
/* Most application bytes of one dtls_send, in either version. */
#define DTLS_APP_MAX (DTLS_MTU - DTLSREC_OVERHEAD)
/* Longest own certificate: the flight buffer less all other messages. */
#define DTLS_CERT_MAX (DTLSFL_CAP - 1024)

/** Configuration; everything viewed is used until the handshake ended.
 * views: priv=caller, cert=caller, peer_fp=caller */
typedef struct {
  const u8*  priv;    /**< P-256 private key, 32 bytes */
  wired_span cert;    /**< its certificate, DER, at most DTLS_CERT_MAX */
  const u8*  peer_fp; /**< SHA-256 of the client's certificate, 32 bytes */
} dtls_cfg;

/** Where output goes. Both functions may call dtls_send and dtls_close on the
 * same dtls. */
typedef struct {
  void* ctx; /**< handed to both functions */
  /** One datagram of at most DTLS_MTU bytes; the view ends with the call. */
  void (*send)(void* ctx, wired_span dg);
  /** One record of application data; the view ends with the call. */
  void (*on_data)(void* ctx, wired_span app);
} dtls_io;

/** SRTP master keys. client_*: what the client protects with. DTLS_SRTP_GCM128
 * uses 12 salt bytes, DTLS_SRTP_CM80 all 14. */
typedef struct {
  u16 profile;         /**< DTLS_SRTP_*, 0: none negotiated */
  u8  client_key[16],  /**< what the client encrypts with */
      server_key[16];  /**< what we encrypt with */
  u8 client_salt[14],  /**< goes with client_key */
      server_salt[14]; /**< goes with server_key */
} dtls_srtp;

enum { DTLS_HANDSHAKE, DTLS_UP, DTLS_CLOSED, DTLS_FAILED };

/** One association. Opaque. */
typedef struct {
  dtls_cfg   cfg;      /**< as given to dtls_init */
  int        state;    /**< DTLS_HANDSHAKE .. DTLS_FAILED */
  usz        step;     /**< client messages accepted since its ClientHello */
  dtlsrec    rec;      /**< keys and record numbers */
  dtlsmsg    in;       /**< the client's handshake messages, reassembled */
  dtlsfl     out;      /**< the flight we sent last */
  dtlsack    ack;      /**< 1.3: records to acknowledge */
  sha256_ctx th;       /**< transcript */
  u64        tx_epoch, /**< newest epoch we send under */
      rx_epoch;        /**< newest epoch we receive under */
  u64 credit;          /**< bytes that may still be sent, until validated */
  int validated;       /**< the client has seen our flight */
  int resend;          /**< send the flight after this datagram */
  int update;          /**< our KeyUpdate is not acknowledged */
  u8  peer_key[64];    /**< client certificate, P-256 X | Y */
  /** 1.3: client handshake traffic secret; 1.2: master secret. */
  u8 secret[48];
  u8 rx_secret[32],      /**< 1.3: client application traffic secret */
      tx_secret[32];     /**< 1.3: our application traffic secret */
  u8        eph[32];     /**< 1.2 X25519 private key */
  u8        randoms[64]; /**< 1.2 client | server */
  dtls_srtp srtp;        /**< what dtls_srtp_keys gives out */
} dtls;

/* Start waiting for a ClientHello. */
void dtls_init(dtls* d, const dtls_cfg* cfg);

/* Process one datagram; it is decrypted in place. */
void dtls_on_dgram(dtls* d, u64 now_ms, wired_mspan dg, const dtls_io* io);

/* Run the timers; call it at least every 100 ms. */
void dtls_tick(dtls* d, u64 now_ms, const dtls_io* io);

/* DTLS_HANDSHAKE .. DTLS_FAILED. The last two are final: keys are gone. A
 * ClientHello that is refused gets an alert but changes nothing here, since
 * it is not authentic; the caller bounds the time a handshake may take. */
int dtls_state(const dtls* d);

/* Send application data, 1 to DTLS_APP_MAX bytes, as one record. 0 when
 * not up or the size is out of range. */
int dtls_send(dtls* d, wired_span app, const dtls_io* io);

/* The SRTP keys: 1 once up with a profile negotiated. */
int dtls_srtp_keys(const dtls* d, dtls_srtp* out);

/* Send close_notify and wipe all keys. */
void dtls_close(dtls* d, const dtls_io* io);

#endif
