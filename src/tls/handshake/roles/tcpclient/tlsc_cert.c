#include "common/bytes/util/be.h"
#include "crypto/pki/encoding/x509/san.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "crypto/pki/trust/castore/pathvalidate.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* Validate the prefix certs[0..k) when its last certificate is issued by
 * a name in the store; a prefix no anchor can end costs no signature
 * check. Counts the validations run in chain_tries. */
static int tlsc_prefix_ok(tlsc* c, const wired_span* certs, usz k) {
  if (!castore_names_issuer(c->trust, certs[k - 1])) {
    return 0;
  }
  c->chain_tries++;
  return castore_validate_chain(c->trust, certs, k, c->now);
}

/* RFC 9846 4.5.1: servers may append certificates the path does not need
 * (extra cross-signs, a root), so prefixes certs[0..k) are tried from the
 * longest down; the first that validates wins. */
static int tlsc_chain_ok(tlsc* c, const wired_span* certs, usz n) {
  for (usz k = n; k > 0; k--) {
    if (tlsc_prefix_ok(c, certs, k)) {
      return 1;
    }
  }
  return 0;
}

/* RFC 9525 6: the leaf names the host we asked for. */
static int tlsc_host_ok(const tlsc* c, wired_span leaf) {
  x509 x;
  return x509_parse(leaf, &x) &&
         x509_san_matches(x.tbs, wired_span_of(c->host, c->host_n));
}

static void tlsc_cert_views(const tls_cert_entry* e, usz n, wired_span* out) {
  for (usz i = 0; i < n; i++) {
    out[i] = wired_span_of(e[i].cert_data, e[i].cert_len);
  }
}

/* RFC 9846 4.5.1: entry extensions must correspond to ones in the
 * ClientHello, and this client offers none that a server answers there
 * (no status_request, no signed_certificate_timestamp).
 * shortcut: tls_cert_entry exposes only the length of an entry's
 * extensions, so a recognized type that belongs in another message also
 * sends unsupported_extension where RFC 9846 4.3 asks for
 * illegal_parameter; upgrade by having cert.c hand out the extension
 * bytes. */
static u8 tlsc_entry_exts_alert(const tls_cert_entry* e, usz n) {
  for (usz i = 0; i < n; i++) {
    if (e[i].ext_len != 0) {
      return TLSC_AL_UNSUPPORTED_EXTENSION;
    }
  }
  return TLSC_AL_NONE;
}

/* At least one entry (RFC 9846 4.5.1: decode_error), an empty
 * certificate_request_context (none was requested: illegal_parameter),
 * and no entry extensions. */
static u8 tlsc_list_shape_alert(
    wired_span ctx, const tls_cert_entry* e, usz n) {
  if (n == 0) {
    return TLSC_AL_DECODE_ERROR;
  }
  if (ctx.n != 0) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  return tlsc_entry_exts_alert(e, n);
}

/* The certificate_list as DER views, leaf first: the alert of a refusal,
 * 0 to accept. */
static u8 tlsc_cert_list(wired_span msg, wired_span* certs, usz* n) {
  tls_cert_entry     e[TLS_CERT_CHAIN_MAX];
  wired_span         ctx;
  tls_cert_chain_out out = {e, TLS_CERT_CHAIN_MAX, n};
  if (!tls_cert_chain(wired_span_of(msg.p + 4, msg.n - 4), &ctx, &out)) {
    return TLSC_AL_DECODE_ERROR;
  }
  tlsc_cert_views(e, *n, certs);
  return tlsc_list_shape_alert(ctx, e, *n);
}

static int tlsc_trusted(tlsc* c, const wired_span* certs, usz n) {
  return tlsc_chain_ok(c, certs, n) && tlsc_host_ok(c, certs[0]);
}

int tlsc_on_cert(tlsc* c, wired_span msg, tlsc_io* io) {
  wired_span certs[TLS_CERT_CHAIN_MAX];
  usz        n     = 0;
  u8         alert = tlsc_cert_list(msg, certs, &n);
  (void)io;
  if (alert != TLSC_AL_NONE) {
    return tlsc_fail(c, TLSC_ERR, alert);
  }
  /* shortcut: castore_validate_chain reports no reason, so expired,
   * unknown CA and name mismatch all send bad_certificate (the code the
   * server role uses) where RFC 9846 6.2 offers certificate_expired and
   * unknown_ca; upgrade when the validator returns the cause. */
  if (!tlsc_trusted(c, certs, n)) {
    return tlsc_fail(c, TLSC_ERR_CERT, TLSC_AL_BAD_CERTIFICATE);
  }
  c->leaf = certs[0];
  transcript_add(&c->tr, msg.p, msg.n);
  c->stage = TLSC_WAIT_CV;
  return 1;
}

/* RFC 9846 4.4.2: every extension (type(2), length(2), data) lies inside
 * the block. The contents are not read: the answer is anonymous and
 * signs nothing, so signature_algorithms is not needed either. */
static int tlsc_cr_exts_ok(wired_span b) {
  usz off = 0;
  while (b.n - off >= 4) {
    off += 4 + be_get_be16(b.p + off + 2);
    if (off > b.n) {
      return 0;
    }
  }
  return off == b.n;
}

/* RFC 9846 4.3 (Table 1): the types the SDK recognizes that the table
 * does not list for CertificateRequest: supported_groups, ALPN,
 * pre_shared_key, early_data, supported_versions, cookie,
 * psk_key_exchange_modes, key_share, quic_transport_parameters. The
 * recognized ones it does list (server_name, signature_algorithms,
 * signature_algorithms_cert) and unknown types pass unread. */
static const u16 tlsc_cr_misplaced[9] = {10, 16, 41, 42, 43, 44, 45, 51, 57};

/* b passed tlsc_cr_exts_ok. */
static u8 tlsc_cr_types_alert(wired_span b) {
  for (usz off = 0; off < b.n; off += 4 + be_get_be16(b.p + off + 2)) {
    if (tlsc_type_in(tlsc_cr_misplaced, 9, be_get_be16(b.p + off))) {
      return TLSC_AL_ILLEGAL_PARAMETER;
    }
  }
  return TLSC_AL_NONE;
}

/* certificate_request_context<0..2^8-1> and the extensions length lie
 * inside the body. */
static int tlsc_cr_ctx_fits(wired_span body) {
  return body.n >= 3 && body.n - 3 >= body.p[0];
}

/* body: certificate_request_context<0..2^8-1>, extensions<0..2^16-1>
 * spanning the rest (an empty block is valid), left in *exts. */
static int tlsc_cr_framed(wired_span body, wired_span* exts) {
  usz off;
  if (!tlsc_cr_ctx_fits(body)) {
    return 0;
  }
  off   = 3 + (usz)body.p[0];
  *exts = wired_span_of(body.p + off, body.n - off);
  return be_get_be16(body.p + off - 2) == exts->n && tlsc_cr_exts_ok(*exts);
}

/* Framing first: a message that cannot be parsed is decode_error (RFC
 * 9846 6), whatever it carries. Then the context, zero length in the
 * main handshake (4.4.2), and a misplaced extension (4.3) are
 * illegal_parameter. 0 accepts. */
static u8 tlsc_cr_alert(wired_span body) {
  wired_span exts;
  if (!tlsc_cr_framed(body, &exts)) {
    return TLSC_AL_DECODE_ERROR;
  }
  if (body.p[0] != 0) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  return tlsc_cr_types_alert(exts);
}

/* RFC 9846 4.4.2: one CertificateRequest may follow EncryptedExtensions;
 * tlsc_on_fin answers it with an empty Certificate (4.5.1.2). */
int tlsc_on_cr(tlsc* c, wired_span msg, tlsc_io* io) {
  u8 alert = tlsc_cr_alert(wired_span_of(msg.p + 4, msg.n - 4));
  (void)io;
  if (c->cert_req) {
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_UNEXPECTED_MESSAGE);
  }
  if (alert != TLSC_AL_NONE) {
    return tlsc_fail(c, TLSC_ERR, alert);
  }
  transcript_add(&c->tr, msg.p, msg.n);
  c->cert_req = 1;
  return 1;
}
