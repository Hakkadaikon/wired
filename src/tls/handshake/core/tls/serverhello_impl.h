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
  u8               seen; /* one bit per allowed extension already taken */
} sh_fields;

/* Read the extension header at offset q of block into *t and *dlen;
 * returns 1 iff the header and its data fit the block. */
int serverhello_ext_hdr(wired_span block, usz q, unsigned* t, usz* dlen);

/* RFC 9846 4.3.1: settle the version of the ServerHello body before the
 * rest is processed; block is its extensions block (empty when absent).
 * Returns 1 with out->version = 0x0304, else 0 with out->alert:
 * decode_error (50) for an extension overrunning the block or a
 * selected_version that is not 2 bytes; without supported_versions
 * protocol_version (70, E.1), or illegal_parameter (47) when random carries
 * a downgrade sentinel; illegal_parameter for a selected_version other than
 * 0x0304; then protocol_version for a legacy_version other than 0x0303 and
 * illegal_parameter for a downgrade sentinel (4.2.3). */
int serverhello_version(
    wired_span body, wired_span block, serverhello_out* out);

/* Walk the ServerHello extensions block into *f; returns 1 iff every
 * extension is well-formed and specified for a ServerHello (key_share,
 * supported_versions, pre_shared_key), none comes twice, no trailing byte
 * follows the last one (RFC 9846 4.3), and a key_share was taken. A refusal
 * sets f->out->alert: decode_error (50) for bad framing or trailing data;
 * illegal_parameter (47) for a second extension of one type, a recognized
 * type that belongs in another message, or a refused key_share;
 * unsupported_extension (110) for any other type; missing_extension (109)
 * when no key_share came. */
int serverhello_walk(wired_span block, sh_fields* f);

#endif
