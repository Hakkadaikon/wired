#ifndef TLS_DTLS_DTLS_H
#define TLS_DTLS_DTLS_H

#include "common/bytes/span/span.h"
#include "crypto/symmetric/hash/hash/sha256.h"
#include "tls/dtls/dtlsack.h"
#include "tls/dtls/dtlsck.h"
#include "tls/dtls/dtlsfl.h"
#include "tls/dtls/dtlsmsg.h"
#include "tls/dtls/dtlsrec.h"

/* DTLS server for WebRTC: DTLS 1.3 (RFC 9147) and 1.2 (RFC 6347) with
 * mutual P-256 certificates, the client's pinned by its SDP fingerprint
 * (RFC 8122), and DTLS-SRTP keys (RFC 5764). No I/O and no clock: the
 * caller passes datagrams and the time in, and sends what comes out.
 *
 * One dtls is one association with one address of a client. By default a
 * ClientHello is answered with a cookie and changes nothing until it comes
 * back with it (dtlsck.h), so a caller need not keep a dtls for an address
 * before that: a fresh one takes the second ClientHello as well. Until the
 * client has shown that it receives what is sent there, no more than three
 * times the received bytes go out (RFC 9147 5.1). */

/* SRTP protection profiles (RFC 5764 4.1.2, RFC 7714 14.2). */
#define DTLS_SRTP_CM80 0x0001
#define DTLS_SRTP_GCM128 0x0007

#define DTLS_MTU 1200 /* largest datagram of a handshake */
/* Largest datagram at all: Ethernet's 1500 less IPv4 and UDP. */
#define DTLS_DGRAM_MAX 1472
/* Most application bytes of one dtls_send, in either version. What fits the
 * path is the caller's to know (RFC 9147 4.4). */
#define DTLS_APP_MAX (DTLS_DGRAM_MAX - DTLSREC_OVERHEAD)
/* Longest own certificate: the flight buffer less all other messages. */
#define DTLS_CERT_MAX (DTLSFL_CAP - 1024)

/** Configuration; everything viewed is used until the handshake ended. All
 * zero after peer_fp accepts no ClientHello: cookies and addr are then
 * missing.
 * views: priv=caller, cert=caller, peer_fp=caller, addr=caller */
typedef struct {
  const u8*  priv;    /**< P-256 private key, 32 bytes */
  wired_span cert;    /**< its certificate, DER, at most DTLS_CERT_MAX */
  const u8*  peer_fp; /**< SHA-256 of the client's certificate, 32 bytes */
  dtlsck*    cookies; /**< secrets of the cookies, shared by the server */
  wired_span addr;    /**< client's address and port, 1..DTLSCK_ADDR bytes */
  /** 1: no cookie exchange. Only where amplification is not a problem, "e.g.,
   * where ICE [RFC8445] has been used to establish bidirectional
   * connectivity" (RFC 9147 5.1; RFC 6347 4.2.1). Neither cookies nor addr
   * is then needed. */
  int skip_cookie;
} dtls_cfg;

/** Where output goes. Both functions may call dtls_send and dtls_close on the
 * same dtls. When the alert that ends it is sent, it has ended already. */
typedef struct {
  void* ctx; /**< handed to both functions */
  /** One datagram: of at most DTLS_MTU bytes, or the one record of a
   * dtls_send, of at most DTLS_DGRAM_MAX. The view ends with the call. */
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
  int reached;         /**< a cookie or the caller vouches for the address */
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

/* What the caller knows of the path: the round trip time in ms (0: unknown),
 * from which the next timer starts (RFC 9147 5.8.2), and, with valid 1, that
 * the client receives at its address, which ends the limit of RFC 9147 5.1.
 * At any time after dtls_init, which forgets both. */
void dtls_set_path(dtls* d, u32 rtt_ms, int valid);

/* The client is at another address now, where it receives; rtt_ms as above.
 * What the old path lost says nothing about this one: a flight that waits
 * for an answer is due at the next dtls_tick, and its timer starts anew. It
 * still goes out DTLSFL_ROUNDS times at most, over all paths. Without such a
 * flight nothing happens. */
void dtls_new_path(dtls* d, u32 rtt_ms);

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
