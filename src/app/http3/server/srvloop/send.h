#ifndef WIRED_SRVLOOP_SEND_H
#define WIRED_SRVLOOP_SEND_H

#include "common/bytes/span/span.h"
#include "tls/handshake/roles/server/server.h"

/** @file
 * RFC 9001 5 / 5.1: seal server-direction outbound packets. The server always
 * seals with its own-direction keys: Initial keys for the ServerHello,
 * SERVER_HS for the Handshake flight, SERVER_AP for 1-RTT payloads. The DCID
 * written toward the client is the client's source id; the SCID is the
 * server's iscid. */

/** Remaining arguments of wired_srvloop_send_initial/send_handshake/send_onertt
 * beyond s and out: the connection id to write as the reply's DCID (the
 * client's SCID, RFC 9000 7.2 — possibly zero-length; every send path writes
 * it, send_initial's keys still come from the odcid recorded at boot), the
 * packet number, the client packet to acknowledge (< 0 for none, unused by
 * send_onertt), and the payload — a TLS flight to wrap in CRYPTO for
 * Initial/Handshake, or the raw 1-RTT payload for send_onertt. */
typedef struct {
  wired_span cli_scid; /**< reply DCID: the client's SCID (RFC 9000 7.2) */
  u64        pn;       /**< the packet number to seal with */
  i64        ack_pn;   /**< client packet to acknowledge, < 0 for none */
  wired_span payload;  /**< TLS flight (Initial/Handshake) or raw 1-RTT bytes */
  u64        crypto_off; /**< CRYPTO stream offset of payload's first byte
                            (RFC 9000 19.6): 0 for an unsplit flight, the
                            chunk's start offset when a Handshake flight is
                            split across packets, or the ServerHello's
                            continuation offset past a HelloRetryRequest on
                            the Initial stream (RFC 9846 4.2.4) */
  /** RFC 9000 13.4.1: cumulative ECN counts for the trailing ACK (all zero
   * = plain ACK). The Initial-space ACK must carry them or an ECN-marking
   * peer (ngtcp2) declares the path not capable on its FIRST acknowledgment
   * and stops marking for good. */
  u64 ect0;
  /** Cumulative count of ECT(1)-marked datagrams (see ect0). */
  u64 ect1;
  /** Cumulative count of CE-marked datagrams (see ect0). */
  u64 ce;
} wired_srvloop_send_in;

/** RFC 9001 6.6: packets kept in hand below the AEAD confidentiality limit
 * for the CONNECTION_CLOSE (and its closing-state repeats) once no Key
 * Update is possible -- wired_srvloop_send_onertt latches
 * AEAD_LIMIT_REACHED (wired_server.ku_error) this far before the limit. */
#define SRVLOOP_KU_CLOSE_MARGIN 64

/** Seal a ServerHello TLS flight into a server Initial packet, addressed to
 * in->cli_scid (RFC 9000 7.2) and protected with the Initial keys derived
 * from the odcid recorded at boot (RFC 9001 5.2). When in->ack_pn >= 0 the
 * flight acknowledges that received client Initial packet number (RFC 9000
 * 13.2.1); ack_pn < 0 sends CRYPTO only. The version (header and Initial
 * keys) is the connection's wire version (RFC 9368 2.3, sdrv_wire_version).
 * @param s the server orchestrator holding the sealing keys
 * @param in the reply DCID, packet number, ACK target, and TLS flight
 * @param out receives the sealed packet
 * @return 1 with out->len set, 0 on overflow. */
int wired_srvloop_send_initial(
    const wired_server* s, const wired_srvloop_send_in* in, wired_obuf* out);

/** Same as wired_srvloop_send_initial, but the Initial keys, the header's
 * Version field, and byte0's type bits all follow `version` (RFC 9369
 * 3.2/3.3.1) -- what accepting a client that already arrived speaking v2
 * replies with (RFC 9368 2: same version the peer used, no VN round trip).
 * @return 1 with out->len set, 0 on overflow or an unencodable version. */
int wired_srvloop_send_initial_ver(
    u32                          version,
    const wired_server*          s,
    const wired_srvloop_send_in* in,
    wired_obuf*                  out);

/** Seal a Handshake TLS flight under SERVER_HS. When in->ack_pn >= 0 the
 * flight acknowledges that received Handshake-space packet number (RFC 9000
 * 13.2.1).
 * @param s the server orchestrator holding the sealing keys
 * @param in the reply DCID, packet number, ACK target, and TLS flight
 * @param out receives the sealed packet
 * @return 1 with out->len set, or 0 if the key is not derived or on
 *   overflow. */
int wired_srvloop_send_handshake(
    const wired_server* s, const wired_srvloop_send_in* in, wired_obuf* out);

/** Seal a raw 1-RTT payload (for example HANDSHAKE_DONE) under SERVER_AP.
 * in->ack_pn is unused (1-RTT sealing never ACKs). Counts the packet
 * toward the AEAD confidentiality limit (RFC 9001 6.6) and, once the limit
 * is reached, initiates a Key Update (6.1) before sealing -- refusing
 * instead while a previous self-initiated update is still unconfirmed
 * (6.2).
 * @param s the server orchestrator holding the sealing keys
 * @param in the reply DCID, packet number, and raw 1-RTT payload
 * @param out receives the sealed packet
 * @return 1 with out->len set, or 0 if the key is not derived, the AEAD
 *   limit forbids sealing, or on overflow. */
int wired_srvloop_send_onertt(
    wired_server* s, const wired_srvloop_send_in* in, wired_obuf* out);

#endif
