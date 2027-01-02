#ifndef WEBRTC_STUN_H
#define WEBRTC_STUN_H

#include "app/webrtc/ice/rtcaddr.h"
#include "common/bytes/span/span.h"

/**
 * @file
 * STUN messages (RFC 8489) as far as an ICE-lite agent needs them: Binding,
 * short-term credentials, FINGERPRINT. The functions that read
 * attributes take only a message that passed stun_wellformed(), which
 * stun_ok() and stun_is_request() include.
 */

#define STUN_HDR 20       /**< header length (RFC 8489 5) */
#define STUN_TXID 12      /**< transaction ID length */
#define STUN_MSG_MAX 1500 /**< longest message read or written: one MTU */

#define STUN_BINDING_REQUEST 0x0001    /**< request class (RFC 8489 5) */
#define STUN_BINDING_INDICATION 0x0011 /**< indication class */
#define STUN_BINDING_SUCCESS 0x0101    /**< success response class */
#define STUN_BINDING_ERROR 0x0111      /**< error response class */

#define STUN_MAPPED_ADDRESS 0x0001     /**< RFC 8489 14.1 */
#define STUN_USERNAME 0x0006           /**< RFC 8489 14.3 */
#define STUN_MESSAGE_INTEGRITY 0x0008  /**< RFC 8489 14.5, HMAC-SHA1 */
#define STUN_ERROR_CODE 0x0009         /**< RFC 8489 14.8 */
#define STUN_UNKNOWN_ATTRIBUTES 0x000a /**< RFC 8489 14.13 */
#define STUN_INTEGRITY_SHA256 0x001c   /**< RFC 8489 14.6, HMAC-SHA256 */
#define STUN_XOR_MAPPED_ADDRESS 0x0020 /**< RFC 8489 14.2 */
#define STUN_PRIORITY 0x0024           /**< RFC 8445 16.1 */
#define STUN_USE_CANDIDATE 0x0025      /**< RFC 8445 16.1 */
#define STUN_SOFTWARE 0x8022           /**< RFC 8489 14.14 */
#define STUN_FINGERPRINT 0x8028        /**< RFC 8489 14.7 */
#define STUN_ICE_CONTROLLED 0x8029     /**< RFC 8445 16.1 */
#define STUN_ICE_CONTROLLING 0x802a    /**< RFC 8445 16.1 */

/** One attribute inside a message. views: v=caller */
typedef struct {
  u16        type; /**< attribute type */
  wired_span v;    /**< value without padding, a view into the message */
  usz        off;  /**< offset of the attribute header in the message */
  usz        next; /**< offset just past the padding */
} stun_attr;

/** Header and attribute framing hold and fill dg exactly (RFC 8489 5, 14). */
int stun_wellformed(wired_span dg);

/** The last attribute is a correct FINGERPRINT (RFC 8489 14.7). */
int stun_fingerprint_ok(wired_span dg);

/** dg is a STUN message of the ICE usage: both checks above (RFC 8489 6.3).
 * Says nothing about who sent it. */
int stun_ok(wired_span dg);

/** stun_ok() and a Binding request. */
int stun_is_request(wired_span dg);

/** The message type: method and class. */
u16 stun_type(wired_span dg);

/** The STUN_TXID octets of the transaction ID, a view into dg. */
const u8* stun_txid(wired_span dg);

/**
 * The first attribute of a type that lies in the protected part: before the
 * first integrity attribute, or anywhere when there is none (RFC 8489 9).
 *
 * @return 1 found, 0 absent (*a is then unspecified)
 */
int stun_find(wired_span dg, u16 type, stun_attr* a);

/** 1 when the protected part has type with a value of exactly n octets. */
int stun_has(wired_span dg, u16 type, usz n);

/**
 * The integrity attribute that authenticates dg: STUN_INTEGRITY_SHA256 when
 * present, else STUN_MESSAGE_INTEGRITY, else 0 (RFC 8489 9.1.3).
 */
u16 stun_mac_type(wired_span dg);

/** The attribute stun_mac_type() names holds the MAC under key, in full
 * length. 0 also when there is none. Constant time in the MAC. */
int stun_mac_ok(wired_span dg, wired_span key);

/** The protected part has a comprehension-required attribute this agent does
 * not know (RFC 8489 6.3.1). */
int stun_has_unknown(wired_span dg);

/**
 * Our username fragment from the datagram: 1 when dg is a Binding request
 * with a USERNAME of "<ours>:<theirs>". Nothing is authenticated yet; use it
 * only to look the agent up.
 *
 * @param dg   any datagram, checked here
 * @param ours receives a view into dg
 */
int stun_peek_ufrag(wired_span dg, wired_span* ours);

/** A message being written. On overflow it stays failed and
 * stun_w_close() reports it. views: none */
typedef struct {
  wired_obuf* out; /**< receives the message, from its first byte */
  int         ok;  /**< 0 once something did not fit */
} stun_w;

/** Start a message of a type with a transaction ID of STUN_TXID octets;
 * what out held is dropped. */
void stun_w_open(stun_w* w, wired_obuf* out, u16 type, const u8* txid);

/** Append one attribute, zero-padded. */
void stun_w_attr(stun_w* w, u16 type, wired_span v);

/** Append XOR-MAPPED-ADDRESS (RFC 8489 14.2). */
void stun_w_xaddr(stun_w* w, const rtcaddr* a);

/** Append ERROR-CODE: code 300-699, short reason (RFC 8489 14.8). */
void stun_w_error(stun_w* w, u16 code, const char* reason);

/** Append UNKNOWN-ATTRIBUTES listing what stun_has_unknown() found in the
 * request dg (RFC 8489 14.13). */
void stun_w_unknown(stun_w* w, wired_span dg);

/** Append the integrity attribute type over everything so far. */
void stun_w_mac(stun_w* w, u16 type, wired_span key);

/** Append FINGERPRINT and finish. @return 1 ok, 0 = it did not fit and out
 * is empty */
int stun_w_close(stun_w* w);

#endif
