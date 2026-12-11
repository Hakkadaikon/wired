#include "common/bytes/util/bytes.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/master.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* A protected record of n content bytes: header, content, the inner
 * type byte and the AES-GCM tag (RFC 9846 5.2). */
#define TLSC_REC(n) (TLSREC_HDR + (n) + 1 + 16)
/* The empty Certificate message: header(4), context length(1),
 * certificate_list length(3). */
#define TLSC_CERT_MSG 8

/* RFC 9846 4.5.3: the client Finished, sealed under the client
 * handshake key. */
static int tlsc_send_fin(tlsc* c, tlsc_io* io) {
  u8 h[32], fin[4 + 32] = {HS_FINISHED, 0, 0, 32};
  transcript_hash(&c->tr, h);
  tls_finished_verify_data(c->c_hs, h, fin + 4);
  return tlsrec_seal(
             &c->wr, TLSREC_HANDSHAKE, wired_span_of(fin, 36), io->out) != 0;
}

/* RFC 9846 4.5.1.2: no certificate to offer, so the answer to a
 * CertificateRequest is an empty context and an empty certificate_list,
 * in its own record; no CertificateVerify follows (4.5.2). */
static int tlsc_send_cert(tlsc* c, tlsc_io* io) {
  static const u8 m[TLSC_CERT_MSG] = {HS_CERTIFICATE, 0, 0, 4};
  if (!c->cert_req) {
    return 1;
  }
  transcript_add(&c->tr, m, sizeof(m));
  return tlsrec_seal(
             &c->wr, TLSREC_HANDSHAKE, wired_span_of(m, sizeof(m)), io->out) !=
         0;
}

/* The client flight is written whole or not at all: 58 bytes, 88 with
 * the Certificate. */
static int tlsc_send_flight(tlsc* c, tlsc_io* io) {
  usz need = TLSC_REC(4 + 32) + c->cert_req * TLSC_REC(TLSC_CERT_MSG);
  if (io->out->cap - io->out->len < need) {
    return 0;
  }
  return tlsc_send_cert(c, io) && tlsc_send_fin(c, io);
}

/* RFC 9846 7.1: application traffic secrets over ClientHello..server
 * Finished (so before the client's own flight joins the transcript),
 * kept for the next generation (7.2). */
static void tlsc_app_secrets(tlsc* c) {
  u8 master[32];
  tls_master_secret(c->hs, master);
  tlsc_derive(c, master, "c ap traffic", c->c_ap);
  tlsc_derive(c, master, "s ap traffic", c->s_ap);
  bytes_wipe(master, sizeof(master));
}

/* RFC 9846 7.3: the application keys replace the handshake keys once the
 * client flight is sealed. */
static void tlsc_app_keys(tlsc* c) {
  tlsrec_keys(&c->rd, c->s_ap);
  tlsrec_keys(&c->wr, c->c_ap);
}

/* RFC 9846 4.5.3: a wrong verify_data is decrypt_error; the Finished
 * ends its record (5.1). 0 accepts. */
static u8 tlsc_fin_alert(const tlsc* c, wired_span msg) {
  u8 h[32];
  if (msg.n != 36) {
    return TLSC_AL_DECODE_ERROR;
  }
  transcript_hash(&c->tr, h);
  if (!tls_finished_check(c->s_hs, h, msg.p + 4)) {
    return TLSC_AL_DECRYPT_ERROR;
  }
  return tlsc_boundary_alert(c);
}

int tlsc_on_fin(tlsc* c, wired_span msg, tlsc_io* io) {
  u8 alert = tlsc_fin_alert(c, msg);
  if (alert != TLSC_AL_NONE) {
    return tlsc_fail(c, TLSC_ERR, alert);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  tlsc_app_secrets(c);
  if (!tlsc_send_flight(c, io)) { /* no room in out */
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_INTERNAL_ERROR);
  }
  tlsc_app_keys(c);
  bytes_wipe(c->priv, sizeof(c->priv));
  bytes_wipe(c->hs, sizeof(c->hs));
  bytes_wipe(c->c_hs, sizeof(c->c_hs));
  bytes_wipe(c->s_hs, sizeof(c->s_hs));
  c->leaf  = wired_span_of(0, 0);
  c->stage = TLSC_DONE;
  c->state = TLSC_OPEN;
  return 1;
}
