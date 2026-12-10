#include "crypto/pki/encoding/x509/san.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "crypto/pki/trust/castore/pathvalidate.h"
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
 * (no status_request, no signed_certificate_timestamp). */
static int tlsc_no_entry_exts(const tls_cert_entry* e, usz n) {
  for (usz i = 0; i < n; i++) {
    if (e[i].ext_len != 0) {
      return 0;
    }
  }
  return 1;
}

/* An empty certificate_request_context (none was requested), at least one
 * entry, and no entry extensions. */
static int tlsc_list_shape_ok(wired_span ctx, const tls_cert_entry* e, usz n) {
  return ctx.n == 0 && n > 0 && tlsc_no_entry_exts(e, n);
}

/* The certificate_list as DER views, leaf first. */
static int tlsc_cert_list(wired_span msg, wired_span* certs, usz* n) {
  tls_cert_entry     e[TLS_CERT_CHAIN_MAX];
  wired_span         ctx;
  tls_cert_chain_out out = {e, TLS_CERT_CHAIN_MAX, n};
  if (!tls_cert_chain(wired_span_of(msg.p + 4, msg.n - 4), &ctx, &out)) {
    return 0;
  }
  tlsc_cert_views(e, *n, certs);
  return tlsc_list_shape_ok(ctx, e, *n);
}

static int tlsc_trusted(tlsc* c, const wired_span* certs, usz n) {
  return tlsc_chain_ok(c, certs, n) && tlsc_host_ok(c, certs[0]);
}

int tlsc_on_cert(tlsc* c, wired_span msg, tlsc_io* io) {
  wired_span certs[TLS_CERT_CHAIN_MAX];
  usz        n = 0;
  (void)io;
  if (!tlsc_cert_list(msg, certs, &n)) {
    return tlsc_fail(c, TLSC_ERR);
  }
  if (!tlsc_trusted(c, certs, n)) {
    return tlsc_fail(c, TLSC_ERR_CERT);
  }
  c->leaf = certs[0];
  transcript_add(&c->tr, msg.p, msg.n);
  c->stage = TLSC_WAIT_CV;
  return 1;
}
