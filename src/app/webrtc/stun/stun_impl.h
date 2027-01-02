#ifndef WEBRTC_STUN_IMPL_H
#define WEBRTC_STUN_IMPL_H

#include "app/webrtc/stun/stun.h"

/* Shared by stun.c (reading), stun_mac.c and stun_write.c. */

#define STUN_COOKIE 0x2112a442u /* RFC 8489 5 */
#define STUN_FP_XOR 0x5354554eu /* RFC 8489 14.7 */
#define STUN_MAC_MAX 32         /* the longer of the two MACs */

/* MAC octets of an integrity attribute type. */
usz stun_mac_len(u16 type);

/* RFC 8489 14.5, 14.6: the MAC of an attribute of this type placed right
 * after head, over head with its length field set to end at that attribute.
 * head.n is STUN_HDR..STUN_MSG_MAX. */
void stun_mac(u16 type, wired_span key, wired_span head, u8 out[STUN_MAC_MAX]);

/* The attribute at off, or 0 when it runs past the message. */
int stun_attr_at(wired_span dg, usz off, stun_attr* a);

/* The first attribute of type that starts before end. */
int stun_find_to(wired_span dg, u16 type, usz end, stun_attr* a);

/* The offset the protected part ends at. */
usz stun_covered(wired_span dg);

/* type is comprehension-required and not known here. */
int stun_type_unknown(u16 type);

/* FINGERPRINT value over the octets before it. */
u32 stun_fp(wired_span head);

#endif
