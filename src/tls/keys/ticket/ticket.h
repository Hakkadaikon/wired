#ifndef TICKET_TICKET_H
#define TICKET_TICKET_H

#include "common/bytes/span/span.h"
#include "tls/ext/stp/server_tp.h"

/* TLS 1.3 NewSessionTicket payload (RFC 9846 4.7.1), the part this SDK
 * persists for session resumption: the resumption secret plus the fields
 * needed to judge whether the ticket is still usable. Sealed opaque to the
 * client; only the server ever parses this struct. */

/* Hash.length of the largest suite (SHA-384); a SHA-256 ticket uses the
 * first 32 bytes. */
#define TICKET_SECRET_LEN 48
#define TICKET_KEY_LEN 32 /* ChaCha20-Poly1305 key (RFC 8439 2.8) */

/* Sealed-ticket framing: nonce || ciphertext || tag. */
#define TICKET_NONCE_LEN 12
#define TICKET_TAG_LEN 16
/* RFC 6066 3: the issuing connection's server_name digest
 * (salpn_sni_digest: SHA-256, all zero = no server_name). */
#define TICKET_SNI_LEN 32
#define TICKET_PLAIN_LEN                                                \
  (TICKET_SECRET_LEN + 8 + 4 + 4 + 1 + 1 + 2 + TICKET_SNI_LEN + 8 + 4 + \
   8 * STP_REMEMBERED_N)
#define TICKET_SEALED_LEN (TICKET_NONCE_LEN + TICKET_PLAIN_LEN + TICKET_TAG_LEN)

/** One resumption ticket's plaintext contents (RFC 9846 4.7.1). */
typedef struct {
  u8  secret[TICKET_SECRET_LEN]; /**< resumption master secret */
  u64 issued_at;                 /**< server clock at issuance */
  u32 lifetime_secs;             /**< ticket_lifetime (RFC 9846 4.7.1) */
  u32 age_add; /**< ticket_age_add (RFC 9846 4.7.1), random per ticket */
  /** RFC 9846 4.3.10: the issuing connection's negotiated ALPN (a
   * salpn_choice), so 0-RTT is only accepted under the same protocol;
   * 0 = not recorded. */
  u8 alpn;
  /** RFC 9846 4.7.1: the ticket_nonce sent with this ticket, kept so the
   * server derives the same PSK when the ticket comes back. */
  u8 ticket_nonce;
  /** RFC 9846 4.3.10/4.3.11: the issuing connection's cipher suite. A
   * resumption must negotiate a suite with the same hash, and 0-RTT the
   * very same suite. */
  u16 suite;
  /** RFC 6066 3: the server_name the session was established under, as
   * salpn_sni_digest; a resumption offering another name is refused. */
  u8 sni[TICKET_SNI_LEN];
  /** RFC 9846 4.7.1: when the full (non-PSK) handshake whose keying
   * material this ticket carries forward took place (same clock as
   * issued_at). A ticket re-issued on a resumed connection inherits it, so
   * the server can cap the total lifetime of that material. */
  u64 origin_at;
  /** RFC 9369 5: the QUIC version of the issuing connection (the
   * negotiated one after compatible version negotiation); a ticket from
   * another version is never accepted. */
  u32 version;
  /** RFC 9000 7.4.1 / RFC 9221 3: the limits the issuing connection
   * advertised (stp_remembered order), so 0-RTT is refused once any of
   * them is lower. */
  u64 tp[STP_REMEMBERED_N];
} ticket;

/* Seal a ticket under the server's fixed key: out receives
 * TICKET_SEALED_LEN bytes (a fresh random nonce, then the encrypted
 * ticket, then the auth tag). The nonce is drawn fresh per call so the same
 * key never reuses a nonce. Returns 1, or 0 when the RNG fails (out holds
 * no ticket then and must not be sent). */
int ticket_seal(const ticket* t, const u8 key[TICKET_KEY_LEN], u8* out);

/* Open a sealed ticket produced by ticket_seal. in must span exactly
 * TICKET_SEALED_LEN bytes. Returns 1 and fills *out on success; returns
 * 0 (leaving *out untouched) if the key is wrong or the bytes were altered. */
int ticket_open(wired_span in, const u8 key[TICKET_KEY_LEN], ticket* out);

#endif
