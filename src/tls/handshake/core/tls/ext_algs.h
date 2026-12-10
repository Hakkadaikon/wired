#ifndef TLS_EXT_ALGS_H
#define TLS_EXT_ALGS_H

#include "common/platform/sys/syscall.h"
#include "tls/handshake/core/tls/handshake.h" /* GROUP_X25519 */

/* RFC 9846 4.3.7: supported_groups, extension_type 0x000a.
 * RFC 9846 4.3.3: signature_algorithms, extension_type 0x000d. Both bodies are
 * a 2-byte list length followed by 2-byte entries. */

#define EXT_SUPPORTED_GROUPS 0x000a
#define EXT_SIGNATURE_ALGORITHMS 0x000d
/* RFC 9846 4.3.3: signature_algorithms_cert, same body shape. */
#define EXT_SIGNATURE_ALGORITHMS_CERT 0x0032

#define SIG_ECDSA_SECP256R1_SHA256 0x0403
#define SIG_ECDSA_SECP384R1_SHA384 0x0503
#define SIG_RSA_PSS_RSAE_SHA256 0x0804
#define SIG_ED25519 0x0807

/* Encode supported_groups offering x25519 only. Returns bytes written into
 * buf (cap total), or 0 if it does not fit. */
usz tls_ext_supported_groups(u8* buf, usz cap);

/* Encode supported_groups offering group only -- RFC 9846 4.3.8: a client
 * lists every group it sends a KeyShareEntry for. Returns bytes written, or
 * 0 if it does not fit. */
usz tls_ext_supported_group(u8* buf, usz cap, u16 group);

/* Encode signature_algorithms offering ecdsa_secp256r1_sha256,
 * rsa_pss_rsae_sha256 and ed25519. Returns bytes written, or 0 if no room. */
usz tls_ext_sig_algs(u8* buf, usz cap);

/* tls_ext_sig_algs plus ecdsa_secp384r1_sha384 (the TLS-over-TCP client's
 * offer: web servers commonly hold P-384 keys). */
usz tls_ext_sig_algs_tcp(u8* buf, usz cap);

/* RFC 9846 4.5.2 / 4.3.3: does the ClientHello's signature_algorithms
 * extension (buf, header included, n readable) name `scheme`? Used by the
 * server to pick the CertificateVerify SignatureScheme it is about to sign
 * with from what the client actually offered, rather than assuming a fixed
 * one. Returns 1 if present, 0 if absent, malformed, or scheme is not in the
 * list. */
int tls_ext_sig_algs_has(const u8* buf, usz n, u16 scheme);

/* RFC 9846 4.3.3: tls_ext_sig_algs_has for the signature_algorithms_cert
 * extension (type 0x0032), the list that judges certificate signatures. */
int tls_ext_sig_algs_cert_has(const u8* buf, usz n, u16 scheme);

/* RFC 9846 4.3.7: `group` appears in the supported_groups extension at buf
 * (header included). What decides whether a share-less ClientHello can be
 * steered to x25519 with a HelloRetryRequest (4.2.4: an HRR may only name a
 * group the client itself offered) or must be rejected outright. Returns 1
 * if present, 0 if absent, malformed, or group is not in the list. */
int tls_ext_groups_has(const u8* buf, usz n, u16 group);

/* RFC 9846 4.3.8: the first group in the supported_groups extension at buf
 * (header included) that this SDK implements (x25519, secp256r1), in the
 * client's preference order. Returns 0 if none is, or the extension is
 * malformed (0 is no implemented group). */
u16 tls_ext_groups_pick(const u8* buf, usz n);

#endif
