#include "common/bytes/util/bytes.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "tls/handshake/core/hrr/hrr_detect.h"
#include "tls/handshake/core/tls/cert.h"
#include "tls/handshake/core/tls/certverify.h"
#include "tls/handshake/core/tls/ext_algs.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/master.h"
#include "tls/handshake/core/tls/schedule.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* Derive-Secret(secret, label, Messages) over the transcript so far
 * (RFC 9846 7.1). */
static void tlsc_derive(
    const tlsc* c, const u8* secret, const char* label, u8 out[32]) {
  u8         h[32];
  hkdf_label l;
  transcript_hash(&c->tr, h);
  l = (hkdf_label){label, wired_cstr_len(label), wired_span_of(h, 32)};
  hkdf_expand_label(secret, &l, wired_mspan_of(out, 32));
}

/* RFC 9846 4.2.3: TLS 1.3 with an x25519 share (tls_parse_server_hello
 * enforces both and the downgrade sentinel), not a HelloRetryRequest. This
 * client never offers a PSK, so a pre_shared_key is an extension it did not
 * send (RFC 9846 4.3, unsupported_extension 6.2). */
static int tlsc_sh_shape(wired_span msg, u8 spub[32], serverhello_out* sh) {
  return !hrr_is_hello_retry(msg.p, msg.n) &&
         tls_parse_server_hello(msg, spub, sh) && !sh->psk_selected;
}

/* Our only suite, the empty legacy_session_id we sent echoed, and the
 * ServerHello ends its record. */
static int tlsc_sh_fields(
    const tlsc* c, wired_span msg, const serverhello_out* sh) {
  return sh->cipher == TLS_AES128_GCM_SHA256 && msg.p[4 + 34] == 0 &&
         tlsc_at_boundary(c);
}

static int tlsc_sh_ok(const tlsc* c, wired_span msg, u8 spub[32]) {
  serverhello_out sh;
  return tlsc_sh_shape(msg, spub, &sh) && tlsc_sh_fields(c, msg, &sh);
}

int tlsc_on_sh(tlsc* c, wired_span msg, tlsc_io* io) {
  u8 spub[32], shared[32];
  (void)io;
  if (!tlsc_sh_ok(c, msg, spub)) {
    return tlsc_fail(c, TLSC_ERR);
  }
  if (!wired_x25519(shared, c->priv, spub)) {
    return tlsc_fail(c, TLSC_ERR); /* RFC 9846 7.4.2: all-zero secret */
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

static int tlsc_cv_valid(const certverify_in* in) {
  return tlsc_offered(in->scheme) && tls_verify_cert_signature(in);
}

/* RFC 9846 4.5.2: the leaf's signature over the transcript through the
 * Certificate. */
int tlsc_on_cv(tlsc* c, wired_span msg, tlsc_io* io) {
  u16           scheme;
  wired_span    sig;
  u8            h[32];
  certverify_in in;
  (void)io;
  transcript_hash(&c->tr, h);
  if (!tlsc_cv_parse(msg, &scheme, &sig)) {
    return tlsc_fail(c, TLSC_ERR);
  }
  in = (certverify_in){scheme, c->leaf, sig, h};
  if (!tlsc_cv_valid(&in)) {
    return tlsc_fail(c, TLSC_ERR_CERT);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  c->stage = TLSC_WAIT_FIN;
  return 1;
}

/* RFC 9846 4.5.3: the client Finished, sealed under the client
 * handshake key. */
static int tlsc_send_fin(tlsc* c, tlsc_io* io) {
  u8 h[32], fin[4 + 32] = {HS_FINISHED, 0, 0, 32};
  transcript_hash(&c->tr, h);
  tls_finished_verify_data(c->c_hs, h, fin + 4);
  return tlsrec_seal(
             &c->wr, TLSREC_HANDSHAKE, wired_span_of(fin, 36), io->out) != 0;
}

/* RFC 9846 7.1: application traffic secrets over ClientHello..server
 * Finished. */
static void tlsc_app_keys(tlsc* c) {
  u8 master[32], c_ap[32], s_ap[32];
  tls_master_secret(c->hs, master);
  tlsc_derive(c, master, "c ap traffic", c_ap);
  tlsc_derive(c, master, "s ap traffic", s_ap);
  tlsrec_keys(&c->rd, s_ap);
  tlsrec_keys(&c->wr, c_ap);
  bytes_wipe(master, sizeof(master));
  bytes_wipe(c_ap, sizeof(c_ap));
  bytes_wipe(s_ap, sizeof(s_ap));
}

static int tlsc_fin_ok(const tlsc* c, wired_span msg) {
  u8 h[32];
  transcript_hash(&c->tr, h);
  return msg.n == 36 && tls_finished_check(c->s_hs, h, msg.p + 4) &&
         tlsc_at_boundary(c);
}

int tlsc_on_fin(tlsc* c, wired_span msg, tlsc_io* io) {
  if (!tlsc_fin_ok(c, msg)) {
    return tlsc_fail(c, TLSC_ERR);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  if (!tlsc_send_fin(c, io)) {
    return tlsc_fail(c, TLSC_ERR);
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
