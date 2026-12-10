#ifndef TLS_SERVERHELLO_H
#define TLS_SERVERHELLO_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 9846 4.2.3: parse a ServerHello handshake message. */

/** Output of tls_parse_server_hello: the negotiated cipher_suite, the
 * selected TLS version (from supported_versions), and psk_selected = 1 when
 * a well-formed pre_shared_key (selected_identity, 2 bytes) was present.
 * alert is meaningful only when the parse returned 0: the AlertDescription
 * (RFC 9846 6) the client sends. By code, not by order (the order of the
 * version checks and of the extension walk is in serverhello_impl.h):
 * decode_error (50) for a message, prefix, extensions block or extension
 * that does not parse; unexpected_message (10) for another message type;
 * protocol_version (70) without supported_versions or for a legacy_version
 * other than 0x0303; illegal_parameter (47) for a selected version other
 * than TLS 1.3, a downgrade sentinel, a non-zero compression method, a
 * second extension of one type, a recognized extension that belongs in
 * another message, or a refused key_share; unsupported_extension (110) for
 * any other extension; missing_extension (109) without key_share. */
typedef struct {
  u16 cipher;
  u16 version;
  u8  psk_selected;
  u8  alert;
} serverhello_out;

/* Parse the ServerHello at buf (including the 4-byte handshake header) and
 * extract the server's 32-byte x25519 key_share public key into server_pub,
 * the negotiated cipher_suite and selected version into *out. Returns 1 on
 * success, 0 (with out->alert set) if truncated, the message is not a
 * ServerHello, legacy_version is not 0x0303, the selected version is not
 * TLS 1.3 or the random carries a downgrade sentinel, the compression
 * method is not 0, an extension is malformed or one the client never
 * offered, bytes trail the extensions block or an extension's data, or the
 * key_share is absent/not x25519 (RFC 9846 4.2.3 / 4.3). */
int tls_parse_server_hello(
    wired_span buf, u8 server_pub[32], serverhello_out* out);

/* Same parse, but accepts either NamedGroup (RFC 9846 4.3.7): x25519 (32-byte
 * key) or secp256r1 (65-byte SEC1 uncompressed key, RFC 9846 4.3.8.2).
 * *group receives which one was found. server_pub must have room for 65
 * bytes -- the caller does not know the group in advance. Returns 1 on
 * success, 0 under the same conditions as tls_parse_server_hello, or if
 * the key_share's group is recognised but neither of the two above. */
int tls_parse_server_hello_group(
    wired_span buf, u8 server_pub[65], u16* group, serverhello_out* out);

#endif
