#ifndef TLS_DTLS_DTLS_IMPL_H
#define TLS_DTLS_DTLS_IMPL_H

/* Internal to the dtls*.c pieces. */

#include "tls/dtls/dtls.h"

/* AlertDescription (RFC 9846 6, RFC 5246 7.2). Handlers return one of
 * these to end the connection with it, or 0 (close_notify, never an
 * error) to go on. */
enum {
  DTLS_A_CLOSE         = 0,
  DTLS_A_UNEXPECTED    = 10,
  DTLS_A_BAD_MAC       = 20,
  DTLS_A_HANDSHAKE     = 40,
  DTLS_A_BAD_CERT      = 42,
  DTLS_A_UNSUP_CERT    = 43,
  DTLS_A_ILLEGAL       = 47,
  DTLS_A_DECODE        = 50,
  DTLS_A_DECRYPT       = 51,
  DTLS_A_VERSION       = 70,
  DTLS_A_INTERNAL      = 80,
  DTLS_A_USER_CANCELED = 90,
  DTLS_A_NO_RENEG      = 100,
  DTLS_A_MISSING_EXT   = 109,
  DTLS_A_NO_ALPN       = 120
};
enum { DTLS_A_WARNING = 1, DTLS_A_FATAL = 2 };

#define DTLS_V13 0xfefc
#define DTLS_V12 0xfefd
#define DTLS_SUITE12 0xc02b /* ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */

enum {
  DTLS_EXT_GROUPS   = 10,
  DTLS_EXT_POINTS   = 11,
  DTLS_EXT_SIGALGS  = 13,
  DTLS_EXT_SRTP     = 14,
  DTLS_EXT_ALPN     = 16,
  DTLS_EXT_EMS      = 23,
  DTLS_EXT_VERSIONS = 43,
  DTLS_EXT_COOKIE   = 44,
  DTLS_EXT_SHARE    = 51,
  DTLS_EXT_RENEG    = 0xff01
};

/* 0 when ok, else alert. */
static inline int dtls_need(int ok, int alert) { return ok ? 0 : alert; }

/* One call into the connection. */
typedef struct {
  dtls*          d;
  u64            now;
  const dtls_io* io;
  int            refused; /* a ClientHello was, or has to come back with a
                           * cookie: the datagram ends there */
} dtls_run;

/* A parsed ClientHello; the spans view the message. */
typedef struct {
  const u8*  random;
  u16        legacy;
  wired_span cookie, suites, comp;
  wired_span exts;    /* the extensions, without the block's length */
  u16        profile; /* chosen SRTP profile, 0: none */
  wired_span alpn;    /* chosen protocol, n 0: none offered */
} dtls_ch;

/* dtls_hello.c: 0 or an alert. */
int dtls_ch_read(wired_span body, dtls_ch* ch);
/* extension_data of type, 1 if the ClientHello has it. */
int dtls_ch_ext(const dtls_ch* ch, u16 type, wired_span* data);
/* v is among the 2-byte entries of list. */
int dtls_list16(wired_span list, u16 v);
/* Version to run: DTLS_V13, DTLS_V12 or 0. */
u16 dtls_ch_version(const dtls_ch* ch);
/* dtls_offer.c: choices both versions make alike. 0 or an alert. */
int dtls_ch_media(dtls_ch* ch);
/* The client can verify a P-256 signature and do X25519. */
int dtls_ch_algs(const dtls_ch* ch);

/* dtls_cookie.c: the cookie exchange is on and no ClientHello accepted yet.
 * Each one is then answered on its own. */
int dtls_listening(const dtls* d);
/* The configuration has what the cookies need. */
int dtls_cookie_ready(const dtls* d);
/* Start over with the numbers of this ClientHello, and what its cookie
 * stands for. */
dtlsck_of dtls_cookie_begin(
    dtls* d, const dtls_ch* ch, const dtlsmsg_whole* m, u8 version);
/* Send a message, as TLS has it, that asks for the ClientHello m again. */
void dtls_cookie_ask(dtls_run* r, const dtlsmsg_whole* m, wired_span tls);
/* 0 to go on or, with r->refused set, to wait for the ClientHello with the
 * cookie; else an alert. */
int dtls_cookie12(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m);
/* dtls_cookie13.c: the same; a good cookie also begins the transcript. */
int dtls_cookie13(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m);

/* dtls_peer.c: the client's certificate (DER) against the fingerprint;
 * keeps its key. 0 or an alert. */
int dtls_peer_cert(dtls* d, wired_span der);
/* A CertificateVerify body (scheme, signature) over hash. */
int dtls_peer_verify(const dtls* d, wired_span body, const u8 hash[32]);

/* A fresh X25519 key pair (RFC 8422 5.10: one per handshake); 0 without
 * randomness. */
int dtls_eph(u8 priv[32], u8 pub[32]);
/* The length of the keying material to export for profile, and its split. */
usz  dtls_srtp_len(u16 profile);
void dtls_srtp_split(dtls_srtp* s, const u8* km);
/* dtls_offer.c: append the use_srtp and ALPN answers as extensions. */
void dtls_put_media(wired_obuf* o, const dtls_ch* ch);

/* dtls_out.c */
void dtls_record(dtls_run* r, u8 type, u64 epoch, wired_span body);
void dtls_alert(dtls_run* r, u8 level, u8 desc);
/* Transmit what the flight still lacks and arm its timer. */
void dtls_flight(dtls_run* r);
void dtls_send_ack(dtls_run* r);
/* Forget everything but the state, which becomes state. */
void dtls_wipe(dtls* d, int state);
/* End in state, with an alert as the last thing sent. */
void dtls_end(dtls_run* r, u8 level, u8 desc, int state);
/* Fatal alert, then DTLS_FAILED. */
void dtls_fail(dtls_run* r, u8 desc);

/* dtls_frag.c */
void dtls_on_handshake(dtls_run* r, const dtlsrec_rec* rec);
/* dtls_hs.c */
int dtls_alive(const dtls* d);
/* The version is known and the client's Finished has not come. */
int dtls_stepping(const dtls* d);
int dtls_is13(const dtls* d);
/* Act on the next message of the client. */
void dtls_deliver(dtls_run* r, const dtlsmsg_whole* m);
/* Feed a whole message (12-byte header included) to the transcript in the
 * negotiated version's form. */
void dtls_th_add(dtls* d, wired_span raw);
void dtls_th_hash(const dtls* d, u8 out[32]);
/* Take the message of tls_n bytes built in dtlsfl_room into the flight and
 * the transcript. */
void dtls_emit(dtls* d, usz tls_n, u64 epoch);
/* The body of a whole message. */
wired_span dtls_body(const dtlsmsg_whole* m);

/* dtls_post.c: after the handshake. */
void dtls_on_ack(dtls_run* r, const dtlsrec_rec* rec);
int  dtls_on_update(dtls_run* r, const dtlsmsg_whole* m);
void dtls_start_update(dtls_run* r);

/* Handshake messages of the client, in order; 0 or an alert. */
typedef int (*dtls_msg_fn)(dtls_run* r, const dtlsmsg_whole* m);
/* dtls13_offer.c: 0 and the client's X25519 share, or an alert. */
int dtls13_check(const dtls_ch* ch, u8 share[32]);
int dtls13_accept(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m);
/* dtls13_flight.c: ServerHello, then, once the handshake keys exist, the
 * rest under server, the server's handshake traffic secret. */
void dtls13_server_hello(dtls* d, const u8 random[32], const u8 pub[32]);
int  dtls13_protected(dtls* d, const dtls_ch* ch, const u8 server[32]);
int  dtls13_cert(dtls_run* r, const dtlsmsg_whole* m);
int  dtls13_verify(dtls_run* r, const dtlsmsg_whole* m);
int  dtls13_finished(dtls_run* r, const dtlsmsg_whole* m);
int  dtls12_accept(dtls_run* r, const dtls_ch* ch, const dtlsmsg_whole* m);
/* dtls12_hello.c: ServerHello .. ServerHelloDone; 0 without randomness or a
 * usable key. */
int dtls12_build(dtls* d, const dtls_ch* ch);
int dtls12_cert(dtls_run* r, const dtlsmsg_whole* m);
int dtls12_kex(dtls_run* r, const dtlsmsg_whole* m);
int dtls12_verify(dtls_run* r, const dtlsmsg_whole* m);
int dtls12_finished(dtls_run* r, const dtlsmsg_whole* m);
/* A handshake message after the 1.2 handshake. */
int dtls12_late(dtls_run* r, const dtlsmsg_whole* m);

#endif
