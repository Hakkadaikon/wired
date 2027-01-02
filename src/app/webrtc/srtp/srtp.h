#ifndef APP_WEBRTC_SRTP_SRTP_H
#define APP_WEBRTC_SRTP_SRTP_H

#include "common/platform/sys/syscall.h"
#include "crypto/symmetric/aead/gcm/gcm.h"
#include "crypto/symmetric/hash/hash/hmac_sha1.h"

/** @file
 * SRTP and SRTCP (RFC 3711) with the two DTLS-SRTP protection profiles
 * browsers and this SDK share: SRTP_AES128_CM_HMAC_SHA1_80 (RFC 5764
 * 4.1.2) and SRTP_AEAD_AES_128_GCM (RFC 7714). One srtp is one direction
 * under one master key. No MKI, key derivation rate 0, no re-keying: when
 * an index space is used up the stream stops (RFC 3711 9.2). */

/** RFC 5764 4.1.2, RFC 7714 14.2: DTLS-SRTP protection profile numbers. */
#define SRTP_PROFILE_CM80 0x0001
#define SRTP_PROFILE_GCM128 0x0007 /**< AEAD_AES_128_GCM */

#define SRTP_KEY_LEN 16  /**< master key octets, both profiles */
#define SRTP_SALT_LEN 14 /**< CM80 master salt octets; GCM uses 12 */

/** SSRCs one direction can carry. An entry is never given back: reusing one
 * under the same key would restart its index and repeat an IV (RFC 7714
 * 8.4). A sender therefore takes its SSRCs from a fixed pool and continues
 * their sequence numbers when a stream gets a new owner. */
#define SRTP_SSRC_MAX 32

/** Replay window in packets (RFC 3711 3.3.2 asks for at least 64). Holds
 * 2 s of 500 packets/s, so a NACKed packet sent again is not too old. */
#define SRTP_WINDOW 1024

/** Octets srtp_protect / srtcp_protect add at most: the 16-octet GCM tag
 * and the 4-octet SRTCP index word. */
#define SRTP_OVERHEAD_MAX 20

/** A replay list: the highest index and a ring of bits for the window. */
typedef struct {
  u64 top;                    /**< highest index seen (sender: last sent) */
  u64 bits[SRTP_WINDOW / 64]; /**< bit (i % SRTP_WINDOW): index i seen */
  u8  live;                   /**< 0 until the first packet */
} srtp_win;

/** Per-SSRC state (RFC 3711 3.2.1): the RTP index is 2^16 * ROC + s_l. */
typedef struct {
  u32      ssrc; /**< the stream */
  srtp_win rtp;  /**< SRTP index and replay list */
  srtp_win rtcp; /**< SRTCP index and its own replay list */
} srtp_stream;

/** Session keys of SRTP or of SRTCP. */
typedef struct {
  gcm_key       enc;                 /**< session encryption key */
  hmac_sha1_key mac;                 /**< session auth key (CM80 only) */
  u8            salt[SRTP_SALT_LEN]; /**< session salt, left-aligned */
} srtp_keys;

/** One direction of an SRTP session. */
typedef struct {
  u16         profile;                /**< SRTP_PROFILE_*, 0 = closed */
  srtp_keys   rtp;                    /**< labels 0-2 */
  srtp_keys   rtcp;                   /**< labels 3-5 */
  usz         n;                      /**< streams in use */
  srtp_stream streams[SRTP_SSRC_MAX]; /**< by order of first packet */
  u64         replayed;               /**< packets refused by a replay list */
  u64         auth_fail;              /**< packets whose tag did not match */
} srtp;

/** Derive the session keys (RFC 3711 4.3) and forget every stream.
 *
 * @param s       the direction
 * @param profile SRTP_PROFILE_CM80 or SRTP_PROFILE_GCM128
 * @param key     SRTP_KEY_LEN master key octets
 * @param salt    14 (CM80) or 12 (GCM) master salt octets
 * @return 1, or 0 for any other profile */
int srtp_init(srtp* s, u16 profile, const u8* key, const u8* salt);

/** Wipe keys and streams. Every later call refuses its packet. */
void srtp_wipe(srtp* s);

/** Encrypt and authenticate an RTP packet in place. The sequence number of
 * each SSRC must move forward, by at most 32768: a repeated or older one is
 * refused, since it would repeat an IV. To resend, keep the protected
 * packet.
 *
 * @param s   the sending direction
 * @param pkt the packet, with room for cap octets
 * @param len its length, updated on success
 * @param cap octets at pkt
 * @return 1, or 0 (packet unchanged) */
int srtp_protect(srtp* s, u8* pkt, usz* len, usz cap);

/** Authenticate and decrypt an SRTP packet in place. State moves only for
 * an authentic packet; an SSRC is stored by its first authentic packet.
 *
 * @return 1 and *len without the tag, or 0: drop the packet */
int srtp_unprotect(srtp* s, u8* pkt, usz* len);

/** srtp_protect for a compound RTCP packet; the index is counted here. */
int srtcp_protect(srtp* s, u8* pkt, usz* len, usz cap);

/** srtp_unprotect for an SRTCP packet, encrypted or not (E flag). On
 * failure the octets at pkt are unspecified. */
int srtcp_unprotect(srtp* s, u8* pkt, usz* len);

#endif
