#ifndef HSPKT_ONERTT_H
#define HSPKT_ONERTT_H

#include "transport/packet/protect/protect/protect.h"

/* RFC 9000 17.3 / RFC 9001 5: 1-RTT (short header) packet protection. The
 * short header is byte0 (high bit 0, fixed bit set), the Destination
 * Connection ID, and a 4-byte packet number. Sealed and header-protected with
 * the 1-RTT keys. */

/** One 1-RTT packet to build: DCID, packet number, plaintext payload, and
 * the Key Phase bit (RFC 9001 6) this packet's protection keys belong to --
 * defaults to 0 for every caller that never rotates (position-initialized
 * literals omitting it get 0, generation 0's phase, matching k's keys
 * before any update). A caller that DOES rotate (srvloop/send.c) must pass
 * its own current generation's phase bit; hspkt_onertt_build has no
 * way to infer it from k alone. */
typedef struct {
  wired_span dcid;
  u64        pn;
  wired_span payload;
  int        phase_bit;
  /** RFC 9000 17.4: the latency spin bit (0x20) to send; 0 when omitted. */
  int spin;
  /** RFC 9287 3: 1 clears the QUIC Bit (0x40) -- only toward a peer that
   * advertised grease_quic_bit; 0 (omitted) keeps it set. */
  int clear_quic_bit;
  /** RFC 10069 2.4: the path whose packet number space pn is from; 0 without
   * multipath. */
  u32 path_id;
} hspkt_onertt_desc;

/* Build one protected 1-RTT packet into out; length to out->len.
 * Returns 1 on success, 0 on overflow (AES-128-GCM; equivalent to
 * hspkt_onertt_build_suite with suite = TLS_AES_128_GCM_SHA256). */
int hspkt_onertt_build(
    const protect_keys* k, const hspkt_onertt_desc* d, wired_obuf* out);

/* Same as hspkt_onertt_build, but seals under the given negotiated TLS
 * 1.3 cipher suite (RFC 9846 B.4). Returns 0 on an unrecognized suite. */
int hspkt_onertt_build_suite(
    u16                      suite,
    const protect_keys*      k,
    const hspkt_onertt_desc* d,
    wired_obuf*              out);

/** One received 1-RTT packet to open in place. largest_pn is the largest
 * packet number already received in the 1-RTT space (0 before any), used to
 * recover the full packet number from its truncated form (RFC 9000 A.3) so
 * the AEAD nonce matches the sender's. */
typedef struct {
  wired_mspan pkt;
  u8          dcid_len;
  u64         largest_pn;
  /** RFC 10069 2.4: the path dcid belongs to; 0 without multipath. */
  u32 path_id;
} hspkt_onertt_open_desc;

/* On success *payload views the plaintext within pkt. Returns 1 on success,
 * 0 on authentication failure or short input (AES-128-GCM; equivalent to
 * hspkt_onertt_open_suite with suite = TLS_AES_128_GCM_SHA256). */
int hspkt_onertt_open(
    const protect_keys*           k,
    const hspkt_onertt_open_desc* d,
    wired_span*                   payload);

/* Same as hspkt_onertt_open, but opens under the given negotiated TLS
 * 1.3 cipher suite (RFC 9846 B.4). Returns 0 on an unrecognized suite. */
int hspkt_onertt_open_suite(
    u16                           suite,
    const protect_keys*           k,
    const hspkt_onertt_open_desc* d,
    wired_span*                   payload);

#endif
