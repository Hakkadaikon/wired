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
 * nomination can be replayed from another one, and a peer with valid
 * credentials can write any source address. Only the very first nomination
 * selects directly; the same check is then made of its address, whose
 * answer tells that it receives and how long a round trip takes
 * (icelite.proven, icelite.rtt_ms). Any later address, also during the DTLS
 * handshake, is *pending* until it has shown that it receives: icelite_probe()
 * gives a Binding request to send there, and only the matching answer moves the
 * selected address (icelite_on_answer()). RFC 8445 asks no such check of a
 * lite agent; it is here so that neither the handshake nor media can be
 * turned on a third party.
 *
 * A proposal ends when another address or the selected one is nominated,
 * with an ICE restart, with an authentic error answer, and after
 * ICELITE_PROBE_LIFE_MS.
 *
 * Firefox 152 nominates once. When a NAT gives it a new port its checks go
 * on from there without USE-CANDIDATE, so such a check makes its address
 * pending too, when nothing came from the selected one for ICELITE_QUIET_MS
 * (see icelite_alive()) and no other is pending.
 *
 * Firefox nominates every pair that works, say one over IPv4 and one over
 * IPv6, and uses the one with the highest priority (RFC 8445 8.1.1). A
 * nomination with a lower PRIORITY than the selected pair's is therefore
 * answered and passed over while that pair is in use, which means: media,
 * a DTLS record or a nomination came from it within ICELITE_QUIET_MS.
 * Chrome, which may change to a lower pair, repeats its nomination.
 */

#define ICELITE_UFRAG 8           /**< characters of our ufrag, 48 bits */
#define ICELITE_PWD 24            /**< characters of our password, 144 bits */
#define ICELITE_CONSENT_MS 30000u /**< RFC 7675 5.1 */
#define ICELITE_SEEN 32           /**< transaction IDs remembered */
#define ICELITE_OUT_MAX 1200      /**< out capacity that fits every reply */

/** Path checks sent for one proposal: the same transaction after 50, 100,
 * 200 and 400 ms more. */
#define ICELITE_PROBES 5
/** A proposal without an answer ends: the 750 ms of the requests and a slow
 * round trip. A browser's next check, 2.5 to 5 s later, begins anew. */
#define ICELITE_PROBE_LIFE_MS 3000
#define ICELITE_PROBE_MS 50 /**< wait after the first; doubles */

/** Silence of the selected address before a check without nomination counts.
 * A browser that still uses it sends media, RTCP or a check more often, and
 * one with two working paths does not make us change between them. */
#define ICELITE_QUIET_MS 2000

/** Longest icelite.software; RFC 8489 14.14 allows 127 characters. */
#define ICELITE_SOFTWARE_MAX 64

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
  u64     heard_ms; /**< last fresh authenticated check or answer */
  u32     prio;     /**< PRIORITY of the nominating check */
  u32     gen;      /**< credentials it was nominated under; 0 = no pair */
  u8      plain;    /**< proposed by a check without USE-CANDIDATE */
} icelite_pair;

/** An accepted request, to tell a replay from a new one. */
typedef struct {
  u8      txid[12]; /**< transaction ID */
  u8      used;     /**< 0 = empty slot */
  rtcaddr from;     /**< where it came from first */
} icelite_seen;

/** The peer's credentials (RFC 8839 5.4: at most 256 characters each). */
typedef struct {
  u8  ufrag[256]; /**< ice-chars */
  u8  pwd[256];   /**< ice-chars, secret */
  u16 ufrag_n;    /**< 0 = not known yet */
  u16 pwd_n;      /**< characters of pwd */
} icelite_remote;

/** The check of the pending address. */
typedef struct {
  u8  txid[12]; /**< unguessable: the answer must carry it */
  u8  tries;    /**< requests sent */
  u64 sent_ms;  /**< when the last one went */
  u64 next_ms;  /**< when the next one may go */
  u64 end_ms;   /**< the proposal ends */
  u64 credit;   /**< octets that may still be sent there: three times those
                 * received, less the replies (as RFC 9147 5.1 does) */
} icelite_path;

/** The agent. Holds secrets: bytes_wipe() it when the peer goes.
 * views: software=caller */
typedef struct {
  icelite_cred   cur;      /**< the credentials we signalled last */
  icelite_cred   old;      /**< before a restart, until it is done */
  icelite_remote remote;   /**< what the offer named */
  u8             tie[8];   /**< ICE-CONTROLLED value (RFC 8445 16.1) */
  icelite_pair   sel;      /**< the selected pair */
  icelite_pair   pend;     /**< proposed, not proven */
  icelite_path   path;     /**< the check of pend */
  u64            alive_ms; /**< last authentic datagram from sel */
  u64            used_ms;  /**< the same without plain checks */
  icelite_seen   seen[ICELITE_SEEN]; /**< ring of accepted requests */
  u32            seen_at;            /**< next slot of seen to use */
  u8             proven;   /**< the selected address answered a check */
  u32            rtt_ms;   /**< round trip of that check, 0 = not measured */
  wired_span     software; /**< SOFTWARE of what is sent to the peer, at most
                            * ICELITE_SOFTWARE_MAX octets; empty, as
                            * icelite_init() leaves it, for none. Who has no
                            * credentials is never told (RFC 8489 16.1.2) */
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
 * credentials, go on until the peer has nominated under the new ones. A
 * pending address is dropped, and the old credentials propose no new one.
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

/** An address that is not proven yet, maybe the selected one; its proposal may
 * have ended since the last call of icelite_probe(). @return 1 set, 0 = none */
int icelite_pending(const icelite* a, rtcaddr* out);

/**
 * The path check to send now, if one is due: a Binding request to the
 * pending address, at most three times the octets that came from there.
 * Call after icelite_on_stun() and with every tick.
 *
 * @param a      the agent
 * @param now_ms monotonic time
 * @param to     receives the address
 * @param out    receives the request; ICELITE_OUT_MAX octets fit it
 * @return 1 = send out to *to, 0 = nothing due
 */
int icelite_probe(icelite* a, u64 now_ms, rtcaddr* to, wired_obuf* out);

/**
 * Handle a STUN datagram that is not a request. Only an answer to the
 * running path check counts: from the pending address, and with the MAC of
 * the peer's password. Success selects that address and is consent for it
 * (RFC 7675 5.1); an error ends the proposal.
 *
 * @return 1 = it did: the selected address is the one that answered, which
 *         it may have been before
 */
int icelite_on_answer(
    icelite* a, u64 now_ms, const rtcaddr* from, wired_span dg);

/**
 * Something authentic came from the selected address besides a check: media,
 * or a DTLS record. A pending address that no nomination named is dropped:
 * the old path works.
 */
void icelite_alive(icelite* a, u64 now_ms);

/**
 * Whether the peer still consents to receive on the selected address: a
 * fresh authenticated check came from it in the last 30 s. Once it lapsed,
 * only a restart or another address brings consent back (RFC 7675 5.1).
 *
 * @return 1 = may send, 0 = send nothing but STUN replies
 */
int icelite_consent(const icelite* a, u64 now_ms);

/**
 * Whether a may be offered as a host candidate (RFC 8445 5.1.1.1): not an
 * unspecified, IPv4-compatible, IPv4-mapped, link-local or site-local
 * address.
 *
 * @param a        an address of this host
 * @param loopback 1 = a loopback address may be: both agents are on one
 *                 host, as in tests
 * @return 1 or 0
 */
int icelite_host_ok(const rtcaddr* a, int loopback);

#endif
