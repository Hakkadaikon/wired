#ifndef TLS_HANDSHAKE_ROLES_TCPCLIENT_TLSC_IMPL_H
#define TLS_HANDSHAKE_ROLES_TCPCLIENT_TLSC_IMPL_H

/* tlsc internals shared by tlsc.c, tlsc_msgbuf.c, tlsc_flight.c and
 * tlsc_cert.c. */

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

/* Record a final error (the first one sticks). Returns 0. */
int tlsc_fail(tlsc* c, int code);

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
int tlsc_on_cv(tlsc* c, wired_span msg, tlsc_io* io);
int tlsc_on_fin(tlsc* c, wired_span msg, tlsc_io* io);

#endif
