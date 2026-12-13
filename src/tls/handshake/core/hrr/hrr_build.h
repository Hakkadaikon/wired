#ifndef HRR_BUILD_H
#define HRR_BUILD_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 9846 4.2.4: HelloRetryRequest is a ServerHello (msg_type 0x02) whose
 * random is the fixed value SHA-256("HelloRetryRequest"). It carries
 * supported_versions (selected_version 0x0304), key_share (selected_group
 * only, no key exchange), and an optional cookie. */

/* RFC 9846 4.3: the "cookie" extension_type (HRR and ClientHello2). */
#define EXT_COOKIE 44

/* The 32-byte HelloRetryRequest random sentinel (RFC 9846 4.2.3). */
extern const u8 hrr_random[32];

/* Build a HelloRetryRequest into out: cipher_suite is the one negotiated
 * from ClientHello1 (RFC 9846 4.2.4: the HRR carries the suite the
 * connection will use, and the client checks it against its own offer);
 * selected_group is the group the client must retry with; sid is the
 * ClientHello's legacy_session_id, echoed (RFC 9846 4.1.3: empty over
 * QUIC, up to 32 bytes over TCP); cookie (may be empty) is echoed in a
 * cookie extension. On success writes the total message length to
 * out->len and returns 1; returns 0 if it does not fit or sid exceeds 32
 * bytes. */
int hrr_build(
    u16         cipher_suite,
    u16         selected_group,
    wired_span  sid,
    wired_span  cookie,
    wired_obuf* out);

/* RFC 9846 4.1: after a HelloRetryRequest, ClientHello1 is replaced in the
 * transcript by a synthetic "message_hash" message: msg_type 254, a 3-byte
 * length equal to ch1_hash_len, and the raw bytes of Hash(ClientHello1).
 * Writes 4 + ch1_hash_len bytes to out (cap must be at least that) and
 * returns the length written, or 0 if it does not fit. */
usz hrr_message_hash(const u8* ch1_hash, usz ch1_hash_len, u8* out, usz cap);

#endif
