#ifndef TLS_HANDSHAKE_CORE_TLS_SERVERHELLO_IMPL_H
#define TLS_HANDSHAKE_CORE_TLS_SERVERHELLO_IMPL_H

/* Internal to the serverhello*.c pieces of this directory. Not public API. */

#include "tls/handshake/core/tls/serverhello.h"

/* Where a walked extension writes its findings. pub_cap is the caller's
 * actual buffer size (32 for the frozen x25519-only entry point, 65 for the
 * either-group one) -- ext_keyshare_parse enforces it before writing a
 * single byte, so a secp256r1 reply can never overrun a 32-byte pub on the
 * x25519-only path (its klen=65 > pub_cap=32 rejects the entry outright). */
typedef struct {
  u8*              pub;
  serverhello_out* out;
  u16              group;
  usz              pub_cap;
  int              have_ks;
  int              x25519_only;
} sh_fields;

/* Walk the ServerHello extensions block into *f; returns 1 iff every
 * extension is well-formed, offered (key_share, supported_versions,
 * pre_shared_key), no trailing byte follows the last one (RFC 9846 4.3), and
 * a key_share was taken. A refusal sets f->out->alert: decode_error (50)
 * for bad framing or trailing data, unsupported_extension (110) for any
 * other type, illegal_parameter (47) for a refused key_share. */
int serverhello_walk(wired_span block, sh_fields* f);

#endif
