#ifndef TLS_CHGUARD_H
#define TLS_CHGUARD_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 8446 4: server-side rejection checks over a ClientHello's extensions
 * block (the 2-byte-length-prefixed TLV sequence past the extensions-length
 * field, TLV bytes only -- no outer length). Each check is independent and
 * MECE: one RFC requirement per function. */

/* RFC 8446 4.2: "There MUST NOT be more than one extension of the same type
 * in a given extension block." exts is the raw TLV sequence (type(2)
 * len(2) data). Returns 1 if every extension_type is distinct and the
 * sequence is well-formed, 0 on a repeat or a malformed TLV. */
int chguard_no_dup_ext(wired_span exts);

/* RFC 8446 4.2.9: pre_shared_key MUST NOT be offered without a
 * psk_key_exchange_modes extension. has_psk is whether pre_shared_key is
 * present; has_modes is whether psk_key_exchange_modes was found at all --
 * whether its list names a mode the server supports only gates PSK
 * selection, never an abort (a client offering only unsupported modes gets
 * a full handshake). Returns 1 if the requirement is met, 0 if PSK was
 * offered without the extension. */
int chguard_psk_modes_ok(int has_psk, int has_modes);

/* RFC 8446 4.2.11: "The pre_shared_key extension MUST be the last extension
 * in the ClientHello". exts is the raw TLV sequence; psk is the located
 * pre_shared_key TLV (header included), or a 0-length span if none was
 * found. Returns 1 if psk is absent, or present and its bytes are exactly
 * the tail of exts; 0 if something follows it. */
int chguard_psk_last(wired_span exts, wired_span psk);

/* RFC 8446 9.2 / 4.2.3 / 4.2.7: a ClientHello without pre_shared_key MUST
 * carry both signature_algorithms and supported_groups. With a
 * pre_shared_key offer neither is required at ClientHello time: the
 * key_share/supported_groups pairing has its own gate (9.2's mutual
 * requirement, sdrv_ch_require_ks_with_groups), a missing usable share ends
 * in the HRR/handshake_failure path (RFC 8446 4.1.1), and
 * signature_algorithms becomes mandatory only if the handshake ends up
 * certificate-authenticated (checked after PSK acceptance is decided,
 * sdrv_ch_require.c). Returns 1 if the requirement is met, 0 otherwise. */
int chguard_require_algs(int has_psk, int found_sig_algs, int found_groups);

/* RFC 8446 4.2: "There are also cases where a client can offer an extension
 * ... An endpoint MUST NOT send an extension in any handshake message where
 * it has not been specified to appear... If an implementation receives an
 * extension which it recognizes and which is not specified for the message
 * in which it appears, it MUST abort the handshake with an
 * "illegal_parameter" alert." exts is the ClientHello's raw TLV sequence.
 * Checks each extension_type this SDK recognizes (RFC 8446's own registry,
 * table in 4.2) against the fixed set of extensions the CH column allows;
 * an unrecognized type is not this SDK's concern (never rejected here) --
 * only a type this code knows is CH-illegal fails. Returns 1 if every
 * recognized extension_type is CH-legal, 0 on the first violation or a
 * malformed TLV. */
int chguard_ch_legal_exts(wired_span exts);

/* RFC 9846 4.3.7: "The named_group_list MUST NOT contain any duplicate
 * entries." data is the supported_groups extension_data (2-byte list
 * length, then NamedGroup entries). Returns 1 if every group is distinct
 * and the list fits data, 0 on a repeat or an overrunning list. */
int chguard_groups_unique(wired_span data);

/* RFC 9846 4.3.8: "Clients MUST NOT offer multiple KeyShareEntry values
 * for the same group." data is the ClientHello key_share extension_data
 * (2-byte client_shares length, then KeyShareEntry values). Returns 1 if
 * no group repeats (an empty client_shares included), 0 on a repeat or an
 * overrunning list. */
int chguard_share_groups_unique(wired_span data);

#endif
