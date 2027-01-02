#ifndef TLS_DTLS_DTLSPAIR_H
#define TLS_DTLS_DTLSPAIR_H

#include "tls/dtls/dtls.h"

/* The associations of one host/port quartet (RFC 9147 5.11, RFC 6347 4.2.8):
 * a client that lost its association, in a reboot say, begins another from
 * the same address. The one in use goes on until the client of the new one
 * has delivered a correct Finished; then it is dropped.
 *
 * Not for WebRTC: there "A new DTLS association can only be established as a
 * result of the successful SDP offer/answer exchange" (RFC 8842 3.1), so a
 * peer has one dtls per offer and a ClientHello on top of it is ignored. */

/** Both. */
typedef struct {
  dtls_cfg cfg;  /**< of both; what it views must stay as long as this */
  dtls     d[2]; /**< the one in use and its possible successor */
  int      cur;  /**< index of the one in use */
} dtlspair;

/* Start waiting for a ClientHello. */
void dtlspair_init(dtlspair* p, const dtls_cfg* cfg);

/* The association in use, for dtls_state, dtls_send, dtls_srtp_keys,
 * dtls_set_path and dtls_close. Ask again after every call below and in every
 * callback. */
dtls* dtlspair_now(dtlspair* p);

/* As dtls_on_dgram; 1 when a new association has taken over: the SRTP keys
 * are new then. */
int dtlspair_on_dgram(
    dtlspair* p, u64 now_ms, wired_mspan dg, const dtls_io* io);

/* As dtls_tick. */
void dtlspair_tick(dtlspair* p, u64 now_ms, const dtls_io* io);

#endif
