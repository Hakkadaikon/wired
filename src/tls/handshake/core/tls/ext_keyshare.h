#ifndef TLS_EXT_KEYSHARE_H
#define TLS_EXT_KEYSHARE_H

#include "common/platform/sys/syscall.h"
#include "tls/handshake/core/tls/handshake.h"

/* RFC 8446 4.2.8: key_share, extension_type 0x0033 (EXT_KEY_SHARE). The
 * ClientHello body is a 2-byte client_shares length followed by KeyShareEntry
 * (group(2) + key length(2) + key). Supported groups: x25519 (32-byte key,
 * RFC 7748) and secp256r1 (65-byte SEC1 uncompressed key, RFC 8446 4.2.8.2 /
 * SEC1 2.3.3). */

/* RFC 8446 4.2.7: the fixed key length for a NamedGroup (32 for x25519, 65
 * for secp256r1), or 0 for an unrecognised group. The single source of truth
 * for this table -- callers that need a group's key length (e.g. building a
 * key_share before an encode/decode call) use this instead of duplicating
 * it. */
usz tls_ext_key_share_len(u16 group);

/* Encode the full ClientHello/ServerHello key_share extension for a single
 * KeyShareEntry: ext_type(2) ext_len(2) shares_len(2) group(2) ke_len(2)
 * pub[pub_len]. pub_len must match group (32 for x25519, 65 for
 * secp256r1). Returns bytes written into buf (cap total), or 0 if it does
 * not fit. */
usz tls_ext_key_share(u8* buf, usz cap, u16 group, const u8* pub, usz pub_len);

/* Read a single KeyShareEntry (group(2) + key length(2) + key) from a
 * ServerHello key_share extension_data at buf (n readable). On success sets
 * *group, copies the key into pub (up to pub_cap bytes) and sets *pub_len to
 * the key length, then returns 1 (*pub_len is unspecified on failure).
 * Returns 0 if truncated, n carries bytes
 * past the entry, the group is not recognised (x25519 or secp256r1), its key
 * length does not match the group's fixed length, or the key does not fit
 * in pub_cap. */
int tls_ext_key_share_parse(
    const u8* buf, usz n, u16* group, u8* pub, usz* pub_len, usz pub_cap);

/* Read the client key for `want_group` from a ClientHello key_share
 * extension_data at buf (n readable): a 2-byte client_shares length then a
 * list of KeyShareEntry (group(2) + key length(2) + key). curl/quiche offer
 * several groups and the wanted one need not be first, so scan the list. On
 * the first entry whose group equals want_group and whose key length matches
 * that group's fixed length, copy the key into pub (up to pub_cap bytes),
 * set *pub_len, and return 1. Returns 0 if no matching entry is present or
 * any length field overruns n (untrusted input). */
int tls_ext_key_share_scan(
    const u8* buf, usz n, u16 want_group, u8* pub, usz* pub_len, usz pub_cap);

/* RFC 9846 4.3.8: 1 if the ClientHello key_share extension_data at buf (n
 * readable; client_shares length, then KeyShareEntry values) lists an entry
 * for group, at any key length -- whether that key is valid for the group
 * is judged when it is taken. 0 if absent or a length field overruns n. */
int tls_ext_key_share_offers(const u8* buf, usz n, u16 group);

/* RFC 9846 4.3.8: "Clients MUST NOT offer any KeyShareEntry values for
 * groups not listed in the client's supported_groups extension." 0 when
 * the key_share extension_data at buf (n readable) holds a usable share
 * (x25519 with 32 bytes, secp256r1 with 65) for a group the
 * supported_groups extension `groups` (header included) does not list;
 * 1 otherwise. Entries the server could never take (unknown group, wrong
 * key length) are not judged here, and an overrunning client_shares
 * length is left to the shape checks. */
int tls_ext_key_share_listed(const u8* buf, usz n, wired_span groups);

#endif
