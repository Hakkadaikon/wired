#ifndef TLS_CERTVERIFY_H
#define TLS_CERTVERIFY_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 8446 4.4.3. SignatureScheme codepoints handled here. */
#define TLS_SCHEME_RSA_PSS_SHA256 0x0804
#define TLS_SCHEME_ECDSA_P256 0x0403
#define TLS_SCHEME_ECDSA_P384 0x0503
#define TLS_SCHEME_ED25519 0x0807

/** RFC 8446 4.4.3: a CertificateVerify to authenticate. cert is the
 * end-entity certificate (DER), sig its signature, transcript_hash the
 * handshake transcript hash the signature covers. */
typedef struct {
  u16        scheme;
  wired_span cert;
  wired_span sig;
  const u8*  transcript_hash; /* 32 bytes, or hash_len for the _ctx form */
} certverify_in;

/* RFC 8446 4.4.3. Verify a server CertificateVerify signature against the
 * end-entity certificate and the handshake transcript hash. The signed
 * content is 64 octets of 0x20, the context string "TLS 1.3, server
 * CertificateVerify", a 0x00 separator, then the transcript hash. in->scheme
 * selects the algorithm and the certificate's public key type. Returns 1 if
 * the signature verifies, 0 otherwise. */
int tls_verify_cert_signature(const certverify_in* in);

/* RFC 8446 4.4.3: tls_verify_cert_signature for either peer and any suite
 * hash. client 1 selects the context string "TLS 1.3, client
 * CertificateVerify" (0: server); in->transcript_hash is hash_len bytes
 * (32 for SHA-256 suites, 48 for SHA-384). */
int tls_verify_cert_signature_ctx(
    const certverify_in* in, int client, usz hash_len);

#endif
