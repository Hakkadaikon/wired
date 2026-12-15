#ifndef TLS_ALPN_H
#define TLS_ALPN_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

/* RFC 7301 3.1: ALPN extension, extension_type 0x0010. ProtocolNameList =
 * list length(2) + (name length(1) + name)*. */

#define ALPN_TYPE 0x0010

/* RFC 7301 3.1: the longest ProtocolNameList body this SDK encodes or
 * remembers (one or more length-prefixed names); shared by the TCP
 * ClientHello's scratch buffer and tlsc_cfg.alpn's bound. */
#define TLS_ALPN_LIST_MAX 255

/* RFC 7301 3.1 / IANA: "http/1.1" as a one-entry ProtocolNameList body
 * (length-prefixed): the TCP client's default offer when tlsc_cfg.alpn
 * is empty. */
#define TLS_ALPN_HTTP11 wired_span_of((const u8*)"\x08http/1.1", 9)

/* Encode a ProtocolNameList holding one protocol: list length(2) +
 * name length(1) + proto. Returns bytes written into out, or 0 if it does not
 * fit or proto.n is 0 or exceeds 0xFF. */
usz tls_alpn_encode(wired_obuf* out, wired_span proto);

/* Wrap an already-prefixed ProtocolNameList body (name length(1) + name,
 * repeated) with its outer list length(2). Returns bytes written into
 * out, or 0 if body is empty, exceeds TLS_ALPN_LIST_MAX or does not fit. */
usz tls_alpn_encode_list(wired_obuf* out, wired_span body);

/* RFC 7301 3.1: m[p..end) parses as (name length(1) + name)*, each name
 * non-empty, exactly filling the range. Shared by the server's
 * ClientHello ALPN parser (salpn_raw_server.c) and the TCP TLS client's
 * offer-list validation (tlsc_alpn_init). */
int tls_alpn_list_ok(const u8* m, usz p, usz end);

/* want is one of the entries in m[p..end) (already tls_alpn_list_ok: this
 * never steps past end). */
int tls_alpn_member(const u8* m, usz p, usz end, wired_span want);

#endif
