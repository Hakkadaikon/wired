#include "common/bytes/util/bytes.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "tls/handshake/core/hrr/hrr_detect.h"
#include "tls/handshake/core/tls/cert.h"
#include "tls/handshake/core/tls/certverify.h"
#include "tls/handshake/core/tls/ext_algs.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/schedule.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* Derive-Secret(secret, label, Messages) over the transcript so far
 * (RFC 9846 7.1). */
void tlsc_derive(
    const tlsc* c, const u8* secret, const char* label, u8 out[32]) {
  u8         h[32];
  hkdf_label l;
  transcript_hash(&c->tr, h);
  l = (hkdf_label){label, wired_cstr_len(label), wired_span_of(h, 32)};
  hkdf_expand_label(secret, &l, wired_mspan_of(out, 32));
}

/* RFC 9846 4.2.3: our only suite and the empty legacy_session_id we
 * sent, echoed. */
static int tlsc_sh_echo_ok(wired_span msg, const serverhello_out* sh) {
  return sh->cipher == TLS_AES128_GCM_SHA256 && msg.p[4 + 34] == 0;
}

/* This client never offers a PSK, so a pre_shared_key is an extension it
 * did not send (RFC 9846 4.3: unsupported_extension); a suite or session
 * id it did not offer is illegal_parameter (4.2.3); and the ServerHello
 * ends its record (5.1). */
static u8 tlsc_sh_fields_alert(
    const tlsc* c, wired_span msg, const serverhello_out* sh) {
  if (sh->psk_selected) {
    return TLSC_AL_UNSUPPORTED_EXTENSION;
  }
  if (!tlsc_sh_echo_ok(msg, sh)) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  return tlsc_boundary_alert(c);
}

/* RFC 9846 4.2.3: the alert a ServerHello is refused with, 0 to accept:
 * TLS 1.3 with an x25519 share (tls_parse_server_hello enforces both and
 * the downgrade sentinel, and names the alert). A HelloRetryRequest is
 * illegal_parameter, the tlsdriver ruling: one group is offered and its
 * share is always sent, so nothing can be retried. */
static u8 tlsc_sh_alert(const tlsc* c, wired_span msg, u8 spub[32]) {
  serverhello_out sh;
  if (hrr_is_hello_retry(msg.p, msg.n)) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  if (!tls_parse_server_hello(msg, spub, &sh)) {
    return sh.alert;
  }
  return tlsc_sh_fields_alert(c, msg, &sh);
}

int tlsc_on_sh(tlsc* c, wired_span msg, tlsc_io* io) {
  u8 spub[32], shared[32];
  u8 alert = tlsc_sh_alert(c, msg, spub);
  (void)io;
  if (alert != TLSC_AL_NONE) {
    return tlsc_fail(c, TLSC_ERR, alert);
  }
  if (!wired_x25519(shared, c->priv, spub)) { /* 7.4.2: all-zero secret */
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_ILLEGAL_PARAMETER);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  tls_handshake_secret(shared, c->hs);
  bytes_wipe(shared, sizeof(shared));
  tlsc_derive(c, c->hs, "c hs traffic", c->c_hs);
  tlsc_derive(c, c->hs, "s hs traffic", c->s_hs);
  tlsrec_keys(&c->rd, c->s_hs);
  tlsrec_keys(&c->wr, c->c_hs);
  c->stage = TLSC_WAIT_EE;
  return 1;
}

/* RFC 9846 4.5.2: scheme(2) and signature<2>, nothing after. */
static int tlsc_cv_parse(wired_span msg, u16* scheme, wired_span* sig) {
  wired_span body = wired_span_of(msg.p + 4, msg.n - 4);
  return tls_certverify_parse(body, scheme, sig) && sig->n + 4 == body.n;
}

/* RFC 9846 4.5.2: the scheme must be one of the signature_algorithms the
 * ClientHello offered (tls_ext_sig_algs_tcp). */
static int tlsc_offered(u16 scheme) {
  u8  ext[16];
  usz n = tls_ext_sig_algs_tcp(ext, sizeof(ext));
  return tls_ext_sig_algs_has(ext, n, scheme);
}

/* RFC 9846 4.5.2: a scheme that was not offered is illegal_parameter, a
 * signature that does not verify decrypt_error. 0 accepts. */
static u8 tlsc_cv_alert(const certverify_in* in) {
  if (!tlsc_offered(in->scheme)) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  if (!tls_verify_cert_signature(in)) {
    return TLSC_AL_DECRYPT_ERROR;
  }
  return TLSC_AL_NONE;
}

/* RFC 9846 4.5.2: the leaf's signature over the transcript through the
 * Certificate. */
int tlsc_on_cv(tlsc* c, wired_span msg, tlsc_io* io) {
  u16           scheme;
  wired_span    sig;
  u8            h[32];
  certverify_in in;
  u8            alert;
  (void)io;
  transcript_hash(&c->tr, h);
  if (!tlsc_cv_parse(msg, &scheme, &sig)) {
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_DECODE_ERROR);
  }
  in    = (certverify_in){scheme, c->leaf, sig, h};
  alert = tlsc_cv_alert(&in);
  if (alert != TLSC_AL_NONE) {
    return tlsc_fail(c, TLSC_ERR_CERT, alert);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  c->stage = TLSC_WAIT_FIN;
  return 1;
}
