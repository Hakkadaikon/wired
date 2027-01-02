#ifndef WEBRTC_ICELITE_H
#define WEBRTC_ICELITE_H

#include "app/webrtc/ice/rtcaddr.h"
#include "common/bytes/span/span.h"

/**
 * @file
 * An ICE-lite agent (RFC 8445 2.5) for one peer with one component: always
 * controlled, sends no checks, answers Binding requests and takes the
 * address the peer nominates.
 *
 * MESSAGE-INTEGRITY does not cover the source address, so a captured
 * nomination can be replayed from another one. Only the very first
 * nomination selects directly. A later one is *pending*: the caller moves
 * to it with icelite_confirm() once an authenticated DTLS or SRTP datagram
 * came from there.
 */

#define ICELITE_UFRAG 8           /**< characters of our ufrag, 48 bits */
#define ICELITE_PWD 24            /**< characters of our password, 144 bits */
#define ICELITE_CONSENT_MS 30000u /**< RFC 7675 5.1 */
#define ICELITE_SEEN 32           /**< transaction IDs remembered */
#define ICELITE_OUT_MAX 1200      /**< out capacity that fits every reply */

#define ICELITE_REPLY 1u    /**< out holds a datagram for `from` */
#define ICELITE_SELECTED 2u /**< a new address is selected, or is pending */

#define ICELITE_RESTARTED 2 /**< icelite_set_remote(): see there */

/** One generation of our credentials. */
typedef struct {
  u8  ufrag[ICELITE_UFRAG]; /**< ice-chars */
  u8  pwd[ICELITE_PWD];     /**< ice-chars, secret */
  u32 gen;                  /**< counts restarts from 1; 0 = unused slot */
} icelite_cred;

/** A nominated candidate pair; its local half is the one host candidate. */
typedef struct {
  rtcaddr addr;     /**< the peer's address */
  u64     heard_ms; /**< last fresh authenticated check from there */
  u32     prio;     /**< PRIORITY of the nominating check */
  u32     gen;      /**< credentials it was nominated under; 0 = no pair */
} icelite_pair;

/** An accepted request, to tell a replay from a new one. */
typedef struct {
  u8      txid[12]; /**< transaction ID */
  u8      used;     /**< 0 = empty slot */
  rtcaddr from;     /**< where it came from first */
} icelite_seen;

/** The agent. Holds secrets: bytes_wipe() it when the peer goes. */
typedef struct {
  icelite_cred cur;                /**< the credentials we signalled last */
  icelite_cred old;                /**< before a restart, until it is done */
  u8           remote[32];         /**< SHA-256 of the peer's credentials */
  u8           have_remote;        /**< remote is set */
  icelite_pair sel;                /**< the selected pair */
  icelite_pair pend;               /**< nominated, not confirmed */
  icelite_seen seen[ICELITE_SEEN]; /**< ring of accepted requests */
  u32          seen_at;            /**< next slot of seen to use */
} icelite;

/**
 * Start an agent with random credentials (RFC 8445 5.3). Checks are answered
 * from here on, before the peer's credentials are known (RFC 8445 7.3).
 *
 * @return 1 ok, 0 = no randomness: the agent must not be used
 */
int icelite_init(icelite* a);

/**
 * Take the ice-ufrag and ice-pwd of an offer. Credentials that differ from
 * the last ones are an ICE restart (RFC 8839 4.4.1.1.1): our own change too
 * and go into the answer. The selected pair, and checks under the old
 * credentials, go on until the peer has nominated under the new ones.
 *
 * @return 0 = outside the grammar of RFC 8839 5.4 (4-256 and 22-256
 *         ice-chars) or no randomness, nothing changed; 1 = taken;
 *         ICELITE_RESTARTED = taken, our credentials are new
 */
int icelite_set_remote(icelite* a, wired_span ufrag, wired_span pwd);

/** Our ufrag, a view into a that the next restart rewrites. */
wired_span icelite_ufrag(const icelite* a);

/** Our password, a view into a that the next restart rewrites. */
wired_span icelite_pwd(const icelite* a);

/** ours (from stun_peek_ufrag()) is a ufrag of this agent, the one before a
 * running restart included. */
int icelite_owns(const icelite* a, wired_span ours);

/**
 * Handle one datagram of the STUN class.
 *
 * @param a      the agent
 * @param now_ms monotonic time
 * @param from   source address of the datagram
 * @param dg     the datagram
 * @param out    receives the reply; ICELITE_OUT_MAX octets fit every one
 * @return ICELITE_REPLY and ICELITE_SELECTED bits, 0 = nothing to do.
 *         ICELITE_SELECTED comes once per address: see icelite_pending()
 */
unsigned icelite_on_stun(
    icelite*       a,
    u64            now_ms,
    const rtcaddr* from,
    wired_span     dg,
    wired_obuf*    out);

/** The address to send to. @return 1 set, 0 = none yet: send nothing */
int icelite_selected(const icelite* a, rtcaddr* out);

/** A nominated address that waits for icelite_confirm(). @return 1 set,
 * 0 = none */
int icelite_pending(const icelite* a, rtcaddr* out);

/**
 * Datagrams that a secret of the session authenticates arrived from `from`:
 * make it the selected address if it is the pending one.
 *
 * @return 1 = the selected address changed, 0 = nothing changed
 */
int icelite_confirm(icelite* a, const rtcaddr* from);

/**
 * Whether the peer still consents to receive on the selected address: a
 * fresh authenticated check came from it in the last 30 s. Once it lapsed,
 * only a restart or another address brings consent back (RFC 7675 5.1).
 *
 * @return 1 = may send, 0 = send nothing but STUN replies
 */
int icelite_consent(const icelite* a, u64 now_ms);

#endif
