#ifndef WIRED_PEM_PEM_H
#define WIRED_PEM_PEM_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/** @file
 * RFC 7468 2-3: textual (PEM) encoding of DER structures. A PEM text is a
 * sequence of "-----BEGIN <label>-----" / "-----END <label>-----" blocks
 * whose body is base64 (RFC 4648 4) of the DER bytes; anything outside the
 * markers (comment lines, `openssl x509 -text` dumps) is ignored. The one
 * entry point walks the text block by block so a fullchain file decodes with
 * repeated calls. */

/** Decode the next PEM block of text at or after *at.
 *
 * Scans forward from *at for a "-----BEGIN <label>-----" line, base64-decodes
 * the body up to the matching "-----END " line into der (appending at
 * der->len, RFC 4648 4: `=`/`==` padding honored, CR/LF skipped), and
 * advances *at past the END line so the following call returns the next
 * block. label receives a view of the bytes between "BEGIN " and the closing
 * dashes (e.g. "CERTIFICATE"), borrowed from text.
 *
 * der is a caller-owned output buffer (see obuf_of): the caller retains
 * ownership and der->p must have room for the decoded bytes, this call only
 * appends and advances der->len, it never allocates or frees.
 *
 * @param text  the whole PEM text (borrowed; must outlive label)
 * @param at    scan cursor into text; advanced past the decoded block
 * @param label receives the block's label as a view into text
 * @param der   receives the decoded DER bytes; the callee advances der->len
 * @return 1 when a block was decoded, 0 when no BEGIN marker remains or the
 *   block is broken (invalid base64, missing END line, or der overflow). */
int wired_pem_next(
    wired_span text, usz* at, wired_span* label, wired_obuf* der);

/** Decode an RFC 4648 4 base64 body (padded quads, CR/LF skipped) into der.
 *
 * Also the decoder of the NIP-98 "Nostr <base64>" token.
 *
 * @param body base64 text (borrowed)
 * @param der  receives the decoded bytes; the callee advances der->len
 * @return 1 on success, 0 on an invalid character, a partial quad or der
 *   overflow. */
int pem_b64_decode(wired_span body, wired_obuf* der);

/** Encode in as RFC 4648 4 base64 (padded, no line breaks) after out->len.
 *
 * Branch-free per sextet, like the decoder. Also the encoder of the
 * WebSocket Sec-WebSocket-Accept value.
 *
 * @param in  bytes to encode (borrowed)
 * @param out receives 4 * ceil(in.n / 3) characters; the callee advances
 *   out->len
 * @return 1 on success, 0 (out untouched) when the text does not fit. */
int pem_b64_encode(wired_span in, wired_obuf* out);

#endif
