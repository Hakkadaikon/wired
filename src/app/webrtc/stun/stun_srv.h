#ifndef WEBRTC_STUN_SRV_H
#define WEBRTC_STUN_SRV_H

#include "app/webrtc/stun/stun.h"

/**
 * @file
 * The basic STUN server (RFC 8489 12): tells a client the address its
 * request came from, so a browser behind a NAT learns its server-reflexive
 * candidate. Stateless; a datagram's source is not proven, so the answer is
 * small and the caller bounds the rate (STUN_SRV_PER_S, tokbucket_take).
 */

/** The longest answer: header and an IPv6 XOR-MAPPED-ADDRESS; an IPv4 one
 * takes 32 octets. The shortest request is 20. */
#define STUN_SRV_MAX 44
/** Answers per second over all clients, and the most held for a burst. */
#define STUN_SRV_PER_S 200

/**
 * Answer a plain Binding request.
 *
 * Nothing but a well-formed Binding request with the magic cookie is
 * answered, and never with an error: a response or indication (two servers
 * would otherwise answer each other), a request with USERNAME or an
 * integrity attribute (an ICE check, which is the ICE agent's to answer) and
 * one with a comprehension-required attribute unknown here are dropped.
 *
 * @param from the datagram's source, IPv4-mapped IPv6 already turned to IPv4
 * @param dg   any datagram
 * @param out  receives the answer from its first byte, room for
 *             STUN_SRV_MAX; out->len is 0 when there is none
 * @return 1 when out is to be sent to from, else 0
 */
int stun_srv_reply(const rtcaddr* from, wired_span dg, wired_obuf* out);

#endif
