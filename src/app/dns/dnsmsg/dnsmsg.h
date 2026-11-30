#ifndef APP_DNS_DNSMSG_DNSMSG_H
#define APP_DNS_DNSMSG_DNSMSG_H

/* DNS message codec for the stub resolver (RFC 1035 4.1): build a
 * one-question A/AAAA query, and pick the address out of its response. */

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"

#define DNSMSG_TYPE_A 1
#define DNSMSG_TYPE_AAAA 28
#define DNSMSG_CLASS_IN 1
#define DNSMSG_HDR_LEN 12
/* RFC 1035 2.3.4: an encoded name is at most 255 octets. */
#define DNSMSG_NAME_MAX 255
/* header + name + QTYPE + QCLASS */
#define DNSMSG_QUERY_MAX (DNSMSG_HDR_LEN + DNSMSG_NAME_MAX + 4)
/* RFC 1035 4.2.1: UDP messages are at most 512 octets (no EDNS sent). */
#define DNSMSG_UDP_MAX 512

/* Write a standard query (RD=1, QDCOUNT 1, QCLASS IN) for host (dotted,
 * no trailing dot, labels 1..63 octets) and qtype (DNSMSG_TYPE_A or
 * DNSMSG_TYPE_AAAA only) into out. Returns its length, or 0 when host does
 * not encode or qtype is another type. */
usz dnsmsg_build_query(
    u8 out[DNSMSG_QUERY_MAX], u16 txid, wired_span host, u16 qtype);

/* 1 if resp answers query: at least query's length, the same ID, and the
 * question equal to query's uncompressed (names ASCII case-insensitive).
 * query must come from dnsmsg_build_query (it is trusted: >= 18 octets).
 * A datagram that fails this is not ours (stray or spoofed) and says
 * nothing about the name. */
int dnsmsg_for_query(wired_span resp, wired_span query);

/* Check resp against query (TXID, QR=1, opcode 0, TC=0, RCODE 0,
 * QDCOUNT 1, the question equal to query's uncompressed, names ASCII
 * case-insensitive) and copy the RDATA of the first answer RR of the
 * asked type and class IN into addr. RR owner names are skipped without
 * following pointers, so an A after a CNAME is taken. Returns 4 (A) or
 * 16 (AAAA), or 0 on any check failure or no such answer. Bytes after the
 * chosen answer (more RRs, authority, additional) are not read. query must
 * come from dnsmsg_build_query. */
usz dnsmsg_parse_answer(wired_span resp, wired_span query, u8 addr[16]);

#endif
