#ifndef TLS_HANDSHAKE_ROLES_TCPCLIENT_TLSC_IMPL_H
#define TLS_HANDSHAKE_ROLES_TCPCLIENT_TLSC_IMPL_H

/* tlsc internals shared by the tlsc*.c files. */

#include "tls/handshake/roles/tcpclient/tlsc.h"

/* tlsc.stage: the next handshake message expected (RFC 9846 2) */
#define TLSC_WAIT_SH 0
#define TLSC_WAIT_EE 1
#define TLSC_WAIT_CERT 2
#define TLSC_WAIT_CV 3
#define TLSC_WAIT_FIN 4
#define TLSC_DONE 5

/* The output buffers of one tlsc_take. */
typedef struct {
  wired_obuf* out;
  wired_obuf* app;
} tlsc_io;

/* RFC 9846 6: AlertDescription close_notify (sent and received at level
 * warning, 6.1; never an abort) */
#define TLSC_CLOSE_NOTIFY 0

/* RFC 9846 6: the AlertDescription values this client sends on abort */
#define TLSC_AL_NONE 0 /* send nothing */
#define TLSC_AL_UNEXPECTED_MESSAGE 10
#define TLSC_AL_BAD_RECORD_MAC 20
#define TLSC_AL_RECORD_OVERFLOW 22
#define TLSC_AL_BAD_CERTIFICATE 42
#define TLSC_AL_ILLEGAL_PARAMETER 47
#define TLSC_AL_DECODE_ERROR 50
#define TLSC_AL_DECRYPT_ERROR 51
#define TLSC_AL_INTERNAL_ERROR 80
#define TLSC_AL_UNSUPPORTED_EXTENSION 110

/* RFC 9846 4.7.3: the sending epoch never exceeds 2^48-1. */
#define TLSC_KU_MAX ((1ULL << 48) - 1)

/* 1 when the extension type is one of set[0..n). */
static inline int tlsc_type_in(const u16* set, usz n, u16 type) {
  usz i = 0;
  while (i < n && set[i] != type) {
    i++;
  }
  return i < n;
}

/* 1 if cfg_alpn is empty (the default will be offered) or a well-formed,
 * bounded ProtocolNameList body (RFC 7301 3.1); called from tlsc_cfg_ok
 * before any other field of cfg_alpn is trusted. */
int tlsc_alpn_cfg_ok(wired_span cfg_alpn);

/* Resolve cfg_alpn (empty: the default "http/1.1") and copy it into
 * c->alpn_off / c->alpn_off_n, both for the ClientHello and for
 * tlsc_alpn_reply_ok's later check. Called once from tlsc_start_seeded;
 * cfg_alpn is already validated by tlsc_cfg_ok (tlsc_alpn_cfg_ok). */
void tlsc_alpn_init(tlsc* c, wired_span cfg_alpn);

/* RFC 7301 3.2: the EncryptedExtensions ALPN reply data names exactly one
 * protocol, and it must be one c->alpn_off offered. On success copies it
 * into c->alpn_sel / c->alpn_sel_n (tlsc_alpn) and returns 1; 0 on a
 * malformed reply or one not offered. */
int tlsc_alpn_reply_ok(tlsc* c, wired_span data);

/* Record a final error code (TLSC_ERR*) and the alert to send for it
 * (TLSC_AL_NONE: none) if the state is live: the first failure sticks.
 * Returns 0. */
int tlsc_fail(tlsc* c, int code, u8 alert);

/* Called once at the end of tlsc_take. RFC 9846 6.2: when the state is an
 * error with an alert to send and the write side is still open, append
 * that fatal alert to out as one record (7 bytes in plaintext before the
 * ServerHello is accepted, else 24 bytes under the write key, RFC 9846
 * 7.3) and close the write side. Without room, or when the seal is
 * refused, nothing is written and the write side is closed all the same. */
void tlsc_alert_flush(tlsc* c, wired_obuf* out);

/* TLSC_AL_NONE at a message boundary (tlsc_at_boundary), else
 * unexpected_message: a message that changes keys must end its record
 * (RFC 9846 5.1). */
u8 tlsc_boundary_alert(const tlsc* c);

/* 1 while the state is not final (handshake or open). */
int tlsc_live(const tlsc* c);

/* 1 when no handshake message is partly received (RFC 9846 5.1: a key
 * change or another record type may only come between messages). */
int tlsc_at_boundary(const tlsc* c);

/* tlsc_start with the 32-byte random and the 32-byte x25519 private key
 * given as seed[0..32) and seed[32..64): the test seam (replaying a
 * captured server flight needs the same ClientHello); production uses
 * tlsc_start. */
int tlsc_start_seeded(
    tlsc* c, const tlsc_cfg* cfg, const u8 seed[64], wired_obuf* out);

/* Derive-Secret(secret, label, Messages) over the transcript so far
 * (RFC 9846 7.1). */
void tlsc_derive(
    const tlsc* c, const u8* secret, const char* label, u8 out[32]);

/* One whole record rec (in rx): unprotect it and hand its content to the
 * alert, handshake or application data handler. */
void tlsc_record(tlsc* c, wired_mspan rec, tlsc_io* io);

/* Handshake-record content: append it to the reassembly buffer and run
 * every whole message through the stage table. */
void tlsc_hs_bytes(tlsc* c, wired_span frag, tlsc_io* io);

/* Stage handlers: msg is one whole handshake message (header included).
 * Each returns 1 to go on, or 0 after tlsc_fail. */
int tlsc_on_sh(tlsc* c, wired_span msg, tlsc_io* io);
int tlsc_on_ee(tlsc* c, wired_span msg, tlsc_io* io);
int tlsc_on_cert(tlsc* c, wired_span msg, tlsc_io* io);
/* RFC 9846 4.4.2: a CertificateRequest, accepted once in place of the
 * Certificate it precedes (the stage stays TLSC_WAIT_CERT); sets
 * cert_req. A second one is unexpected_message, a framing error
 * decode_error, a non-empty context or an extension that belongs in
 * another message (RFC 9846 4.3) illegal_parameter. */
int tlsc_on_cr(tlsc* c, wired_span msg, tlsc_io* io);
int tlsc_on_cv(tlsc* c, wired_span msg, tlsc_io* io);
int tlsc_on_fin(tlsc* c, wired_span msg, tlsc_io* io);
/* After the handshake (RFC 9846 4.7): a NewSessionTicket is ignored; a
 * KeyUpdate advances the read key and, when it asks for one, is answered
 * under the old write key, which then advances too. */
int tlsc_on_nst(tlsc* c, wired_span msg, tlsc_io* io);
int tlsc_on_ku(tlsc* c, wired_span msg, tlsc_io* io);

#endif
