#ifndef TLS_HANDSHAKE_ROLES_TCPSERVER_TLSS_IMPL_H
#define TLS_HANDSHAKE_ROLES_TCPSERVER_TLSS_IMPL_H

/* tlss internals shared by the tlss*.c files. */

#include "tls/handshake/roles/tcpserver/tlss.h"

/* tlss.stage: the next client handshake message expected (RFC 9846 2) */
#define TLSS_ST_CH 0   /* ClientHello */
#define TLSS_ST_CH2 1  /* ClientHello after our HelloRetryRequest */
#define TLSS_ST_FIN 2  /* client Finished; the server flight is sent */
#define TLSS_ST_DONE 3 /* handshake done */

/* RFC 9846 6: the AlertDescription values this server sends */
#define TLSS_AL_NONE 0 /* send nothing; also close_notify (6.1) */
#define TLSS_AL_UNEXPECTED_MESSAGE 10
#define TLSS_AL_BAD_RECORD_MAC 20
#define TLSS_AL_RECORD_OVERFLOW 22
#define TLSS_AL_ILLEGAL_PARAMETER 47
#define TLSS_AL_DECODE_ERROR 50
#define TLSS_AL_DECRYPT_ERROR 51
#define TLSS_AL_INTERNAL_ERROR 80

/* The output buffers of one tlss_take. */
typedef struct {
  wired_obuf* out;
  wired_obuf* app;
} tlss_io;

/* tlss_init with the 32-byte ServerHello.random and the 32-byte x25519
 * private key given as seed[0..32) and seed[32..64): the test seam;
 * production uses tlss_init. Returns 1. */
int tlss_init_seeded(tlss* t, const tlss_cfg* cfg, const u8 seed[64]);

/* 1 while the state is not final (handshake or open). */
int tlss_live(const tlss* t);

/* 1 once the server's write key is a protected one (the flight is
 * sealed): alerts go under it, application data may be sealed. */
int tlss_keyed(const tlss* t);

/* Record TLSS_ERR and the alert to send (TLSS_AL_NONE: none) if the state
 * is live: the first failure sticks. Returns 0. */
int tlss_fail(tlss* t, u8 alert);

/* RFC 9846 6.2: send the pending fatal alert once, plaintext before the
 * server flight, else under the write key; the write side closes. Then a
 * failed connection wipes its secrets and record keys (RFC 9846 6). */
void tlss_alert_flush(tlss* t, wired_obuf* out);

/* Derive-Secret(secret, label, Messages) over the transcript so far
 * (RFC 9846 7.1). */
void tlss_derive(
    const tlss* t, const u8* secret, const char* label, u8 out[32]);

/* The whole record in rx: unprotect it and dispatch its content. */
void tlss_record(tlss* t, tlss_io* io);

/* Handshake-record content: reassemble and run every whole message. */
void tlss_hs_bytes(tlss* t, wired_span frag, tlss_io* io);

/* 1 when no handshake message is partly received (RFC 9846 5.1). */
int tlss_at_boundary(const tlss* t);

/* TLSS_AL_NONE at a message boundary, else unexpected_message: a message
 * after which the keys change must end its record (RFC 9846 5.1). */
u8 tlss_boundary_alert(const tlss* t);

/* The keys after the ServerHello: seal the flight fl (EncryptedExtensions
 * ..Finished) into out, then switch the write key to the application one
 * (tlss_fin.c). Room is the caller's check. */
void tlss_keys(tlss* t, wired_span fl, wired_obuf* out);

/* Message handlers: msg is one whole handshake message, header included,
 * and the last one of its record when tlss_at_boundary. Each returns 1 to
 * go on or 0 after tlss_fail. */
int tlss_on_ch(tlss* t, wired_span msg, tlss_io* io);
int tlss_on_fin(tlss* t, wired_span msg, tlss_io* io);
int tlss_on_ku(tlss* t, wired_span msg, tlss_io* io);

#endif
