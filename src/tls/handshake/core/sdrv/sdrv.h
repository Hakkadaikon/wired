#ifndef SDRV_SDRV_H
#define SDRV_SDRV_H

#include "common/bytes/span/span.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "crypto/pki/cert/p256cert/p256cert.h"
#include "crypto/pki/trust/castore/castore.h"
#include "tls/ext/salpn/negotiate.h"
#include "tls/ext/salpn/sni_check.h"
#include "tls/ext/stp/server_tp.h"
#include "tls/handshake/core/tls/cert.h"
#include "tls/handshake/core/tls/initial.h"
#include "tls/handshake/core/tls/suitehash.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/keys/ticket/ticket.h"

/** @file
 * RFC 9846 4 / RFC 9001 4: server-side handshake driver. Receives the client
 * ClientHello and emits the real TLS bytes of the server flight (ServerHello +
 * EncryptedExtensions + CertificateRequest (under client authentication) +
 * Certificate + CertificateVerify + Finished). Pure orchestration over the
 * existing build/sign/key-schedule parts. */

/** RFC 9846 4.4.2 / 4.5.1.3: client certificate authentication off (the
 * default: no CertificateRequest is sent). */
#define WIRED_CLIENT_AUTH_OFF 0
/** Request a client certificate; a client that sends none continues
 * unauthenticated (wired_server_peer_cert reports none). */
#define WIRED_CLIENT_AUTH_OPTIONAL 1
/** Request a client certificate; a client that sends none is refused with
 * certificate_required (alert 116). */
#define WIRED_CLIENT_AUTH_REQUIRED 2

/** RFC 9846 4.3.2: octets of the HelloRetryRequest cookie this server
 * sends (a random value, 128 bits so it cannot be guessed). */
#define SDRV_HRR_COOKIE_LEN 16

/** Server Handshake flight buffer, sized past a real 9-cert
 * amplificationlimit chain's flight (EncryptedExtensions + 9 CERTIFICATE
 * entries + CertificateVerify + Finished) with headroom -- matches
 * srvrun_conn.boot_hs, the buffer the QUIC flight is copied into for
 * retransmission. See TLS_CERT_CHAIN_MAX/WIRED_CERTRELOAD_CHAIN_MAX. */
#define SDRV_FLIGHT_MAX 16384

/** Server-side handshake driver state. Members are grouped by alignment
 * (8-byte, 4, 2, then byte arrays) to keep the struct free of padding.
 * views: certs=own|env|slot|caller, alpn_tok=own|caller,
 * raw_alpns=own|caller, alpn_absent=own|caller */
typedef struct {
  wired_span certs[TLS_CERT_CHAIN_MAX]; /**< RFC 9846 4.5.1
                                         * certificate_list, leaf first
                                         * (caller-owned views in
                                         * external-chain mode) */
  usz        cert_count; /**< 0 = nothing to send (flight build fails) */
  transcript tr;         /**< RFC 9846 4.1 Transcript-Hash */
  stp_limits limits;     /**< advertised tunable limits (0 = defaults) */
  /** peer's max_datagram_frame_size (0x20, RFC 9221 3) from the
   * ClientHello transport parameters; 0 = not advertised (peer does not
   * support DATAGRAM) */
  u64 peer_max_datagram_frame_size;
  /** peer's max_idle_timeout (0x01, RFC 9000 10.1) in ms from the
   * ClientHello transport parameters; 0 = absent (no limit). */
  u64 peer_max_idle_timeout;
  /** The client's initial_max_path_id (0x3e, RFC 10069 2.1); valid while
   * mp_on is 1. */
  u64 peer_max_path_id;
  /** RFC 9287 3: 1 when the ClientHello carried grease_quic_bit (empty
   * value) -- the client accepts a cleared QUIC Bit, so 1-RTT packets to it
   * may grease the bit (wired_srvloop_send_onertt). */
  int peer_grease_quic_bit;
  /** draft-ietf-quic-reliable-stream-reset-11 3: 1 when the ClientHello
   * carried reset_stream_at (empty value) -- the client accepts
   * RESET_STREAM_AT (0x24) frames. */
  int peer_reset_stream_at;
  u64 peer_initial_max_data; /**< peer's initial_max_data (0x04, RFC 9000
                              * 18.2) from the ClientHello transport
                              * parameters -- the connection-level credit
                              * this endpoint may send the peer, before any
                              * MAX_DATA update; 0 = absent (send nothing,
                              * the RFC's safe default) */
  u64 peer_initial_max_stream_data_bidi_local; /**< peer's
                                                * initial_max_stream_data_bidi_local
                                                * (0x05, RFC 9000 18.2): the TP
                                                * sender's own locally-initiated
                                                * streams' credit, i.e. what
                                                * THIS endpoint may send on a
                                                * client-initiated (HTTP/3
                                                * request) stream; 0 = absent */
  /** peer's initial_max_stream_data_bidi_remote (0x06, RFC 9000 18.2): the
   * per-stream credit for bidi streams the REMOTE endpoint (this server)
   * initiates toward the TP sender, e.g. a server-opened WebTransport bidi
   * stream; 0 = absent (send nothing until MAX_STREAM_DATA). */
  u64 peer_initial_max_stream_data_bidi_remote;
  /** peer's initial_max_stream_data_uni (0x07, RFC 9000 18.2): the
   * per-stream credit for uni streams this server opens toward the TP
   * sender, e.g. a server-opened WebTransport uni stream; 0 = absent. */
  u64 peer_initial_max_stream_data_uni;
  /** peer's initial_max_streams_uni (0x09, RFC 9000 18.2): how many uni
   * streams THIS endpoint may open toward the peer before a MAX_STREAMS
   * raise; 0 = absent (the RFC's default: open none until the peer grants).
   */
  u64 peer_initial_max_streams_uni;
  /** 1 + the peer's ack_delay_exponent (0x0a, RFC 9000 18.2), 0 = not
   * advertised (or no ClientHello taken): the reader applies the default 3.
   * The +1 keeps an explicit 0 apart from absence. */
  u64 peer_ack_delay_exponent_p1;
  /** 1 + the peer's max_ack_delay in ms (0x0b, RFC 9000 18.2), 0 = not
   * advertised: the reader applies the default 25. */
  u64 peer_max_ack_delay_p1;
  /** The raw protocol id when alpn is SALPN_RAW (e.g. "moqt-19"): a view
   * into raw_alpns, so it lives as long as that configuration. Empty
   * otherwise. The server layer reads it to tell raw from h3. */
  wired_span alpn_tok;
  /** Configured raw-QUIC ids (sdrv_set_raw_alpns), or 0 for none. */
  const char* raw_alpns;
  /** TCP mode: the protocol id assumed when the ClientHello carries no
   * ALPN extension (sdrv_set_alpn_absent), or 0 to refuse it. */
  const char* alpn_absent;
  /** 1: pick ALPN in the client's order (salpn_raw_pick) instead of this
   * server's (salpn_raw_pick_server, the default) -- for clients that
   * ignore the selected protocol (sdrv_set_alpn_client_order). */
  int alpn_client_order;
  /** 1: TLS over TCP (sdrv_set_tcp) -- no QUIC transport parameters, an
   * echoed legacy_session_id, raw ALPN ids only, no PSK. */
  int tcp;
  /** RFC 9308 13: WIRED_VERSIONS_* bits this server accepts (0 = all),
   * set by sdrv_set_versions; compatible version negotiation and the
   * advertised Available Versions draw from this set. */
  u32 versions;
  /** RFC 9368 2.3: WIRED_VERSIONS_* bits compatible version negotiation
   * may move a connection to (0 = keep the client's Chosen Version), set
   * by sdrv_set_prefer_versions. */
  u32 prefer_versions;
  /** RFC 9001 8.2: the CRYPTO_ERROR (0x0100 | TLS alert) recorded when
   * sdrv_recv_client_hello rejects the ClientHello -- currently only
   * set to missing_extension (RFC 9846 B.2: alert 109 = 0x6d, so 0x016d)
   * when the quic_transport_parameters extension (0x39) is absent. 0 when
   * the last call succeeded. */
  u64 last_error;
  /** 1 when ticket_key is set; 0 disables resumption. */
  int has_ticket_key;
  /** RFC 9846 4.4.2: WIRED_CLIENT_AUTH_* (sdrv_set_client_auth). Not off:
   * a full handshake sends a CertificateRequest, and an offered PSK, 0-RTT
   * and session tickets are all refused (RFC 9846 4.5: no certificate
   * authentication on a PSK handshake). */
  int client_auth;
  /** The trust store client certificates must chain to; set whenever
   * client_auth is not off. */
  const castore* client_ca;
  /** RFC 9846 Appendix F.5: 1 once the application asked for 0-RTT
   * (sdrv_set_early_data); 0, the sdrv_init default, resumes as 1-RTT
   * only and issues tickets without early_data. */
  int early_data_enabled;
  /** RFC 9846 4.3.11/4.3.11.2: set by sdrv_recv_client_hello when the
   * ClientHello's pre_shared_key ticket opened under ticket_key and its
   * binder verified. psk_secret (the opened ticket's resumption secret) is
   * only meaningful when this is 1. */
  int psk_accepted;
  /** RFC 9846 4.7.1: the accepted ticket's origin_at (the original full
   * handshake's time), carried into tickets issued on this connection;
   * meaningful when psk_accepted. */
  u64 psk_origin_at;
  /** RFC 9846 4.3.9: 1 when the ClientHello's psk_key_exchange_modes
   * offered psk_dhe_ke, the only mode this server resumes with. Recorded
   * before PSK selection: without it the PSK is not selected (full
   * handshake, no abort) and no session ticket is issued. Set by
   * sdrv_recv_client_hello. */
  int psk_dhe_ke;
  /** RFC 9846 4.3.10 / RFC 9001 4.6.1/9.2: set by
   * sdrv_recv_client_hello when the ClientHello carries early_data
   * (0x002a) alongside an accepted pre_shared_key AND the presented ticket
   * is on its first use (RFC 9846 8.1 single-use enforcement,
   * zerortt_seen_check). A replayed ticket's early_data is refused
   * (this stays 0) even though psk_accepted may still be 1 -- 0-RTT alone is
   * rejected, ordinary PSK/1-RTT resumption still proceeds. */
  int early_data_accepted;
  /** RFC 9001 4.9.3: set (with early_keys zeroed) by
   * sdrv_discard_early_keys once 1-RTT keys are installed; sdrv_early_keys
   * refuses from then on while early_data_accepted keeps recording that
   * early data was used. */
  int early_keys_dropped;
  int hs_ready; /**< hs_secret derived */
  /** RFC 7301 3.1/3.2: this server's negotiated ALPN protocol -- the
   * first entry of the client's list that is h3, hq-interop or one of
   * raw_alpns (salpn_raw_pick_server: this server's preference order, or
   * salpn_raw_pick with alpn_client_order). SALPN_NONE if nothing matched: the
   * flight is then refused with no_application_protocol (0x178). */
  salpn_choice alpn;
  /** RFC 9846 4.2.4: set by sdrv_recv_client_hello when the
   * ClientHello carried no x25519 key_share, meaning a HelloRetryRequest
   * must be sent (sdrv_build_hrr) instead of the normal server flight.
   * Cleared once sdrv_build_hrr has produced the HRR. */
  int hrr_needed;
  /** 1 once sdrv_build_hrr has emitted a HelloRetryRequest for this
   * connection; the next sdrv_recv_client_hello call is then the
   * post-HRR second ClientHello and must offer the same cipher_suite (RFC
   * 9846 4.2.2) and gets its transcript message_hash-transformed (4.1). */
  int hrr_sent;
  /** RFC 6066 3: the ClientHello's server_name extension checked against
   * this driver's own certificate (salpn_sni_check), set by
   * sdrv_recv_client_hello. SALPN_SNI_ABSENT when the client sent
   * no server_name, SALPN_SNI_MALFORMED when it did not parse.
   * sdrv_recv_client_hello itself continues in every case; the caller
   * (server.c) closes via sdrv_enforce_sni. */
  salpn_sni_outcome sni_outcome;
  /** RFC 6066 3: salpn_sni_digest of the server_name when sni_outcome is
   * SALPN_SNI_MATCH, all zero otherwise. Sealed into every ticket this
   * connection issues; a ticket whose digest differs is not resumed. */
  u8 sni_digest[SALPN_SNI_DIGEST];
  /** RFC 9846 4.3.3: 1 when every certificate in the chain is signed with
   * a scheme the client's signature_algorithms_cert (or, absent that,
   * signature_algorithms) lists. The chain is sent either way (4.5.1.2). */
  int cert_sigs_offered;
  /** RFC 9368 2.2: the QUIC version the client's Initial actually arrived
   * in, recorded via sdrv_set_client_version before
   * sdrv_recv_client_hello. 0 (never set) is treated as VERSION_1
   * everywhere it is read. */
  u32 client_version;
  /** RFC 9368 2.3: the compatible version this server selected from the
   * ClientHello's version_information transport parameter (most preferred
   * mutually supported entry), set by sdrv_recv_client_hello. 0 while no
   * version_information arrived or nothing better was offered -- the
   * flight then stays in client_version (see sdrv_wire_version). */
  u32 negotiated_version;
  /** RFC 9846 4.3.7 NamedGroup negotiated for the ECDHE key_share
   * (GROUP_X25519 or GROUP_SECP256R1); sdrv_init sets GROUP_X25519.
   * Governs how server_priv/server_pub/client_pub are interpreted. */
  u16 group;
  u16 cipher_suite; /**< RFC 9846 B.4 / RFC 9001 9.3: this server's
                     * negotiated TLS 1.3 cipher suite (AES_128_GCM_
                     * SHA256 preferred, then CHACHA20_POLY1305_SHA256,
                     * then AES_256_GCM_SHA384), set by
                     * sdrv_recv_client_hello.
                     * Governs ServerHello.cipher_suite and the
                     * Handshake/1-RTT key derivation and packet
                     * protection; Initial packet protection (RFC 9001
                     * 5.2) is unaffected and stays AES-128-GCM. */
  /** The cipher_suite negotiated from ClientHello1, recorded when hrr_sent
   * becomes 1 so ClientHello2 can be checked against it. */
  u16 hrr_cipher_suite;
  u8  server_priv[32]; /**< ECDHE private scalar (RFC 7748 x25519 or the
                        * P-256 SEC1 scalar, per group); always 32
                        * bytes for either supported group. */
  u8 server_pub[65];   /**< ECDHE public key_share: 32-byte RFC 7748 x25519,
                        * or 65-byte SEC1 uncompressed P-256 (RFC 9846
                        * 4.3.8.2), per group. */
  u8 p256_priv[32];    /**< RFC 5480 ECDSA P-256 signing scalar; also the
                        * TBS signer for a self-built certificate */
  /** self-signed P-256 cert DER (owned) */
  u8 cert_buf[P256CERT_DER_MAX];
  /** RFC 5280 4.2.1.6: see wired_srvboot_id.san_ipv4's doc. All-zero (the
   * zero-initialized default) means omit -- 0.0.0.0 is never a real peer, so
   * this needs no separate "is it set" flag. */
  u8 san_ipv4[4];
  u8 client_pub[65]; /**< RFC 9846 4.3.8 client key_share, group above */
  u8 client_sid[32]; /**< RFC 9846 4.2.2 legacy_session_id */
  u8 client_sid_len; /**< 0..32 */
  /** RFC 9846 4.7.1: this server's session-ticket encryption key, or
   * has_ticket_key 0 to disable resumption entirely (pre_shared_key is then
   * never inspected). Set once at sdrv_init from
   * sdrv_init_in.ticket_key. */
  u8 ticket_key[TICKET_KEY_LEN];
  /** The previous-generation ticket key (key rotation): a ticket that does
   * not open under ticket_key is tried under this one. sdrv_init sets it
   * to ticket_key; sdrv_set_ticket_key_prev overrides it. */
  u8 ticket_key_prev[TICKET_KEY_LEN];
  /** RFC 9846 4.7.1: UNIX epoch seconds a presented ticket's lifetime is
   * checked against; 0 (sdrv_init's default) reads wired_clock_epoch_secs()
   * at each check. sdrv_set_ticket_now overrides it. */
  u64 ticket_now_secs;
  /** The opened ticket's resumption secret; meaningful when psk_accepted. */
  u8 psk_secret[TICKET_SECRET_LEN];
  /** RFC 9846 4.3.10 / RFC 9001 4.6.1: the 0-RTT packet-protection keys,
   * meaningful only when early_data_accepted is 1 and early_keys_dropped
   * is 0. */
  initial_keys early_keys;
  /** RFC 9846 7.1 Handshake Secret (Hash.length bytes) */
  u8 hs_secret[TLS_HASH_MAX];
  /** RFC 9846 7.1 server hs traffic secret (Hash.length bytes) */
  u8 s_hs_traffic[TLS_HASH_MAX];
  /** RFC 9846 7.1: the ECDHE shared secret the flight derivation computed
   * (x25519 output, or the P-256 x-coordinate -- 32 bytes either way), kept
   * so the connection's packet-protection key schedule reuses it instead of
   * repeating the scalar multiply. Meaningful once hs_ready is 1. */
  u8 ecdhe_secret[32];
  /** RFC 9001 5.2 Initial-key derivation input: the DCID of the Initial
   * packet actually being processed right now. After a Retry this is the
   * Retry's own SCID (the client's second Initial is keyed off it), never
   * the original DCID -- mixing the two here breaks decryption of every
   * post-Retry Initial. */
  u8 odcid[20];
  u8 odcid_len; /**< bytes used in odcid (0..20) */
  u8 iscid[20]; /**< RFC 9000 7.3 server SCID */
  u8 iscid_len; /**< bytes used in iscid (0..20) */
  /** RFC 9000 7.3 original_destination_connection_id transport parameter
   * value: the true first Initial's DCID. Equal to odcid on the direct
   * accept path; after a Retry it is the token-recovered original while
   * odcid above has already moved on to the Retry's SCID. */
  u8 tp_odcid[20];
  u8 tp_odcid_len; /**< bytes used in tp_odcid (0..20) */
  u8 rscid[20];    /**< RFC 9000 7.3 retry_source_connection_id --
                    * the Retry packet's SCID, advertised only when
                    * a Retry preceded this handshake */
  u8 rscid_len;    /**< bytes used in rscid; 0 = no Retry */
  /** RFC 9000 7.3: the Source CID of the client's Initial as seen on the
   * wire; initial_source_connection_id must equal it. */
  u8 peer_scid[20];
  /** Bytes used in peer_scid (0..20). */
  u8 peer_scid_len;
  /** 1 once sdrv_set_peer_scid ran: only a driver that saw the Initial
   * header can check initial_source_connection_id against it. */
  u8 peer_scid_set;
  /** RFC 10069 2: 1 once a ClientHello with initial_max_path_id was taken
   * while limits.max_paths is set -- both sides offer multipath. Its frames
   * and nonce are for 1-RTT packets only, once the handshake is complete. */
  u8 mp_on;
  /** stateless_reset_token (RFC 9000 10.3.1/18.2) for iscid, advertised in
   * the EncryptedExtensions transport parameters when sreset_token_set is 1.
   * The caller derives it from a restart-stable secret (sreset_key_
   * derive) -- a per-boot token would be useless, since the reset it
   * authorizes is exactly the "server lost its state" signal. */
  u8 sreset_token[16];
  u8 sreset_token_set; /**< 1 once sreset_token holds a real token */
  /** RFC 9846 4.1: Hash(ClientHello1) under the negotiated suite's hash
   * (Hash.length bytes), computed when hrr_needed is set
   * so sdrv_build_hrr can fold the message_hash synthetic message into
   * the transcript without keeping ClientHello1's raw bytes around. */
  u8 ch1_hash[TLS_HASH_MAX];
  /** RFC 9846 4.3.2: the random cookie sdrv_build_hrr sent; ClientHello2
   * must echo it unchanged. shortcut: stateful (the slot waits for
   * ClientHello2 anyway), seal ch1_hash/suite/group into it when HRR must
   * survive without the slot. */
  u8 hrr_cookie[SDRV_HRR_COOKIE_LEN];
  /** RFC 9000 9.6/18.2: the preferred_address transport parameter this
   * flight advertises, set via sdrv_set_preferred_address before the
   * flight is built. pref_cid_len 0 (never set) omits the parameter. The
   * embedded CID carries sequence number 1 (RFC 9000 5.1.1), so whoever
   * routes it must register it, and no NEW_CONNECTION_ID frame may reuse
   * that sequence for a different CID. */
  u8 pref_v4[4];
  /** Port of the advertised IPv4 address, host byte order (encoded
   * big-endian on the wire). */
  u16 pref_v4_port;
  /** IPv6 address of the preferred_address parameter, network byte
   * order. All-zero when only IPv4 is advertised. */
  u8 pref_v6[16];
  /** Port of the advertised IPv6 address, host byte order (encoded
   * big-endian on the wire). */
  u16 pref_v6_port;
  /** The connection ID embedded in the parameter (sequence number 1). */
  u8 pref_cid[20];
  /** Length of pref_cid in bytes; 0 omits the whole parameter. */
  u8 pref_cid_len;
  /** Stateless reset token paired with the embedded CID. */
  u8 pref_token[16];
} sdrv;

/** Inputs to sdrv_set_preferred_address: both addresses in network byte
 * order, the CID the migrating client will use (sequence 1), and its
 * stateless reset token (RFC 9000 9.6/18.2). */
typedef struct {
  const u8* v4;      /**< 4 bytes */
  u16       v4_port; /**< host byte order; encoded big-endian */
  const u8* v6;      /**< 16 bytes */
  u16       v6_port; /**< host byte order; encoded big-endian */
  const u8* cid;     /**< cid_len bytes */
  u8        cid_len; /**< 1..20 */
  const u8* token;   /**< 16 bytes */
} sdrv_pref_addr;

/** RFC 9000 9.6: arm the preferred_address transport parameter for this
 * connection's flight. Call after sdrv_init, before the flight is built.
 * @param s driver state
 * @param p the addresses, CID and token to advertise. */
void sdrv_set_preferred_address(sdrv* s, const sdrv_pref_addr* p);

/** RFC 7301 3.2: also select the raw-QUIC application ids in raw_alpns
 * (see wired_srvboot_id.raw_alpns's doc; 0, the sdrv_init default, selects
 * only h3 and hq-interop). Call after sdrv_init, before the ClientHello.
 * raw_alpns must outlive the connection: alpn_tok views into it.
 * @param s driver state
 * @param raw_alpns space-separated protocol ids, or 0 */
void sdrv_set_raw_alpns(sdrv* s, const char* raw_alpns);

/** RFC 7301 3.2: select ALPN in the client's preference order instead of
 * this server's (raw_alpns in order, then h3, then hq-interop). For an
 * interop endpoint whose peers speak their first offer whatever the server
 * selected (msquic offers [hq-interop, h3] and then talks hq-interop).
 * @param s driver state
 * @param on 1 client order, 0 server order (the sdrv_init default) */
void sdrv_set_alpn_client_order(sdrv* s, int on);

/** TLS 1.3 over TCP (TLS records) instead of QUIC. On: the
 * quic_transport_parameters extension is neither required, read nor sent;
 * a non-empty legacy_session_id is accepted and echoed (RFC 9846 4.1.3);
 * ALPN is picked from raw_alpns only (never h3/hq-interop, alert 120
 * otherwise); TLS_AES_128_GCM_SHA256 must be offered (alert 40, the record
 * layer's only suite); pre_shared_key is ignored, so no resumption, no
 * 0-RTT and no ticket. HelloRetryRequest stays. Call after sdrv_init.
 * @param s driver state
 * @param on 1 TCP mode, 0 QUIC (the sdrv_init default) */
void sdrv_set_tcp(sdrv* s, int on);

/** RFC 7301 3.2: in TCP mode, the protocol id assumed for a ClientHello
 * without an ALPN extension; the EncryptedExtensions then carries no ALPN.
 * tok must outlive the connection: alpn_tok views into it.
 * @param s driver state
 * @param tok the assumed id, or 0 (the sdrv_init default) for alert 120 */
void sdrv_set_alpn_absent(sdrv* s, const char* tok);

/** RFC 9308 13: restrict the versions compatible version negotiation may
 * select and the version_information this server advertises.
 * @param s driver state
 * @param versions WIRED_VERSIONS_* bits, 0 = every supported version (the
 *        sdrv_init default) */
void sdrv_set_versions(sdrv* s, u32 versions);

/** RFC 9368 2.3: name the versions compatible version negotiation moves a
 * connection to when the client lists one (and sdrv_set_versions accepts
 * it).
 * @param s driver state
 * @param prefer WIRED_VERSIONS_* bits, 0 = keep the client's Chosen
 *        Version (the sdrv_init default) */
void sdrv_set_prefer_versions(sdrv* s, u32 prefer);

/** Inputs to sdrv_init.
 *
 * server_priv_x25519/server_pub_x25519 are the ECDHE key pair. sign_priv is
 * the ECDSA P-256 signing scalar; in self-signed mode (chain is NULL or
 * chain_count is 0) it also signs the driver's own generated certificate's
 * TBS. chain/chain_count, when non-empty, are an externally issued
 * certificate chain (leaf first, views the caller keeps alive through the
 * handshake) to send instead of a self-signed certificate; chain_count over
 * TLS_CERT_CHAIN_MAX makes the flight unbuildable (cert_count stays 0),
 * not a truncated/overflowing copy. sign_priv must satisfy 1 <= d <= n-1
 * (FIPS 186-5 6.4.1); out of range, no certificate or CertificateVerify is
 * produced and full handshakes fail (PSK resumption, which sends neither,
 * is unaffected). views: server_priv_x25519=caller,
 * server_pub_x25519=caller, sign_priv=caller, chain=caller,
 * san_ipv4=caller, ticket_key=caller */
typedef struct {
  const u8*         server_priv_x25519; /**< ECDHE x25519 private (32 bytes) */
  const u8*         server_pub_x25519;  /**< ECDHE x25519 public (32 bytes) */
  const u8*         sign_priv; /**< ECDSA P-256 signing scalar (32 bytes) */
  const wired_span* chain;     /**< external chain, leaf first; NULL for
                                * self-signed mode (caller keeps the views
                                * alive through the handshake) */
  usz chain_count;             /**< entries in chain; 0 = self-signed mode */
  /** RFC 5280 4.2.1.6: see wired_srvboot_id.san_ipv4's doc. 0 to omit. */
  const u8* san_ipv4;
  /** RFC 5280 4.1.2.5.1: see wired_srvboot_id.now_secs's doc. Only used in
   * self-signed mode (ignored when an external chain is given). 0 to keep
   * the fixed 2020-2030 window (tests only). */
  u64 now_secs;
  /** RFC 9846 4.7.1: this server's session-ticket encryption key
   * (TICKET_KEY_LEN bytes), or 0 to disable session resumption --
   * sdrv_recv_client_hello then never inspects pre_shared_key. */
  const u8* ticket_key;
} sdrv_init_in;

/** Hold the server key material. If in->chain is NULL/empty, build the
 * self-signed P-256 certificate from in->sign_priv (a key outside [1, n-1]
 * builds none: cert_count == 0); otherwise copy the chain views (leaf
 * first) as the certificate_list to send. Init transcript/key schedule.
 * @param s driver state to initialize
 * @param in key material and optional external certificate chain */
void sdrv_init(sdrv* s, const sdrv_init_in* in);

/** RFC 9000 7.3: record the ODCID (the DCID of the client's first Initial)
 * and the ISCID (the server's source connection id) to advertise in the
 * EncryptedExtensions transport parameters. Must be called before
 * build_server_flight.
 * @param s driver state
 * @param odcid DCID of the client's first Initial packet
 * @param iscid the server's source connection id
 * @return 1 on success, 0 if either length exceeds 20. */
int sdrv_set_cids(sdrv* s, wired_span odcid, wired_span iscid);

/** RFC 9000 7.3, post-Retry accept: odcid is the Initial-key derivation
 * input (the Retry's own SCID -- the client's second Initial is keyed off
 * it, RFC 9001 5.2), iscid the server's own source connection id as usual,
 * and true_odcid the ORIGINAL first Initial's DCID recovered from the
 * Retry token -- advertised as original_destination_connection_id instead
 * of odcid, which has already moved on.
 * @return 1 on success, 0 if any length exceeds 20. */
int sdrv_set_cids_retried(
    sdrv* s, wired_span odcid, wired_span iscid, wired_span true_odcid);

/** Record the Retry packet's SCID for the retry_source_connection_id
 * transport parameter (RFC 9000 7.3) -- only after a Retry actually
 * happened; never call it on the direct-accept path.
 * @param s the server driver
 * @param rscid the Retry's source connection id (at most 20 bytes)
 * @return 1 on success, 0 when rscid exceeds 20 bytes */
int sdrv_set_retry_scid(sdrv* s, wired_span rscid);

/** Record the Source CID of the client's Initial (RFC 9000 7.3): the
 * ClientHello must then carry an initial_source_connection_id equal to it,
 * or it is rejected with TRANSPORT_PARAMETER_ERROR.
 * @param s the server driver
 * @param scid the client's Initial Source CID (at most 20 bytes)
 * @return 1 on success, 0 when scid exceeds 20 bytes */
int sdrv_set_peer_scid(sdrv* s, wired_span scid);

/** Key rotation: also open presented tickets under prev (TICKET_KEY_LEN
 * bytes, copied), the previous generation of the ticket key. Call after
 * sdrv_init, before sdrv_recv_client_hello.
 * @param s driver state
 * @param prev the previous ticket key */
void sdrv_set_ticket_key_prev(sdrv* s, const u8* prev);

/** Pin the clock presented tickets' lifetimes are checked against. Test
 * seam; production never calls it (a non-zero value freezes the clock so
 * tickets never expire). Pins only the ticket lifetime check -- 0-RTT
 * freshness and the replay window read the real clock. Call after
 * sdrv_init.
 * @param s driver state
 * @param secs UNIX epoch seconds; 0 reads the real clock */
void sdrv_set_ticket_now(sdrv* s, u64 secs);

/** RFC 9846 Appendix F.5: "TLS implementations MUST NOT enable 0-RTT ...
 * unless specifically requested by the application." on = 1 accepts
 * 0-RTT on a resumed connection (still subject to the replay, freshness
 * and ALPN gates); 0 (the sdrv_init default) never does. Call after
 * sdrv_init, before sdrv_recv_client_hello.
 * @param s driver state
 * @param on 1 to accept 0-RTT, 0 to refuse it */
void sdrv_set_early_data(sdrv* s, int on);

/** RFC 9846 4.4.2 / 4.5.1.3: request and verify a client certificate.
 * Call after sdrv_init, before sdrv_recv_client_hello. A mode other than
 * WIRED_CLIENT_AUTH_OFF needs a trust store (fail closed).
 * @param s driver state
 * @param mode WIRED_CLIENT_AUTH_OFF, _OPTIONAL or _REQUIRED
 * @param ca the client CA trust store, kept alive by the caller for the
 *   connection; may be 0 only when mode is off
 * @return 1, or 0 (nothing changed) for an unknown mode or a mode that
 *   needs ca without one. */
int sdrv_set_client_auth(sdrv* s, int mode, const castore* ca);

/** RFC 9846 4.1: fold the ClientHello into the transcript and take the
 * client's x25519 key_share.
 *
 * RFC 9846 4.3.11/4.3.11.2 session resumption, only when has_ticket_key: if
 * the ClientHello carries no pre_shared_key extension, behavior is exactly
 * the full-handshake path above (psk_accepted stays 0). A pre_shared_key
 * whose psk_key_exchange_modes lacks psk_dhe_ke is likewise a silent
 * fallback (RFC 9846 4.3.9: the PSK is not selected, the handshake
 * continues with a certificate). Otherwise this opens the offered ticket
 * (its identity bytes) under ticket_key; a ticket that fails to open
 * (wrong key, malformed, tampered) is a silent MAY-degrade to a full
 * handshake (psk_accepted stays 0, no error). A ticket that opens has its
 * PSK binder verified against the resumption secret and the truncated
 * ClientHello; a binder mismatch instead makes this whole call fail (0) --
 * RFC 9846 4.3.11.2 MUST abort the handshake, never fall back silently. On
 * a verified binder, psk_accepted is set to 1 and psk_secret holds the
 * opened ticket's resumption secret, for sdrv_build_server_flight's key
 * schedule. RFC 9846 9.2: signature_algorithms is judged only after this
 * PSK decision -- an accepted PSK needs none; a declined PSK without it is
 * rejected with missing_extension (alert 109).
 *
 * RFC 9001 8.2: a ClientHello missing the quic_transport_parameters
 * extension (0x39) is rejected before any other field is taken; s->last_error
 * is set to the missing_extension CRYPTO_ERROR (0x016d) in that case.
 * @param s driver state
 * @param ch_msg the ClientHello handshake message bytes
 * @param ch_len length of ch_msg in bytes
 * @return 1 on success (with or without an accepted PSK), 0 if the
 *   ClientHello itself is malformed/unsupported, lacks the
 *   quic_transport_parameters extension, or a presented PSK binder fails
 *   verification. */
int sdrv_recv_client_hello(sdrv* s, const u8* ch_msg, usz ch_len);

/** RFC 6066 3: the outcome of checking the last ClientHello's server_name
 * against this driver's own certificate (set by sdrv_recv_client_hello
 * via salpn_sni_check). SALPN_SNI_ABSENT if the client sent no
 * server_name or no certificate was available yet to check against;
 * SALPN_SNI_MALFORMED if the extension did not parse. A SALPN_SNI_MISMATCH
 * never fails the handshake on its own (RFC 6066 3 permits continuing); a
 * caller that wants to enforce unrecognized_name checks this and closes with
 * err_crypto(TLS_ALERT_UNRECOGNIZED_NAME) itself.
 * @param s driver state
 * @return the last checked SNI outcome. */
salpn_sni_outcome sdrv_sni_outcome(const sdrv* s);

/** RFC 6066 3: opt-in enforcement of the last checked SNI outcome. A
 * SALPN_SNI_MISMATCH sets s->last_error to
 * err_crypto(TLS_ALERT_UNRECOGNIZED_NAME) and fails, a
 * SALPN_SNI_MALFORMED sets err_crypto(50) (decode_error, RFC 9846 6.2)
 * and fails; MATCH and ABSENT are no-ops. Call right after a successful
 * sdrv_recv_client_hello when the caller wants unrecognized_name
 * enforced instead of RFC 6066 3's silent-continue default.
 * @param s driver state
 * @return 1 to continue, 0 if the caller must reject the handshake. */
int sdrv_enforce_sni(sdrv* s);

/** RFC 9368 2.2: record the QUIC version the client's Initial arrived in,
 * so sdrv_recv_client_hello can validate the version_information
 * parameter's Chosen Version against it (RFC 9368 4) and
 * sdrv_wire_version can fall back to it while nothing better was
 * negotiated. Call after sdrv_init, before sdrv_recv_client_hello.
 * @param s driver state
 * @param version the client Initial's long-header Version field. */
void sdrv_set_client_version(sdrv* s, u32 version);

/** RFC 9368 2.3: the QUIC version every packet of this server's flight (and
 * everything after it) must be sent and read in -- the negotiated
 * compatible version once sdrv_recv_client_hello selected one from the
 * client's version_information, else the client's own Initial version
 * (VERSION_1 when that was never recorded either).
 * @param s driver state
 * @return the connection's wire version (never 0). */
u32 sdrv_wire_version(const sdrv* s);

/** RFC 9846 4.2.4: 1 when the last sdrv_recv_client_hello call found no
 * x25519 key_share and a HelloRetryRequest must be sent before anything
 * else -- the caller must call sdrv_build_hrr instead of proceeding to
 * sdrv_build_server_flight.
 * @param s driver state
 * @return 1 if a HelloRetryRequest is pending, 0 otherwise. */
int sdrv_hrr_pending(const sdrv* s);

/** 0-RTT is ever admitted: the application enabled it
 * (sdrv_set_early_data), and never on a raw-QUIC
 * id (draft-ietf-moq-transport-18 3.3.1 / -22 6.3.1 let a relay refuse
 * it). A session ticket issued here advertises early data only when this
 * holds (RFC 9846 4.3.10).
 * @param s driver state
 * @return 1 if 0-RTT may be accepted, 0 otherwise. */
int sdrv_early_allowed(const sdrv* s);

/** RFC 9846 8.1 across processes: move this process's 0-RTT replay tracker
 * into an anonymous shared mapping, so fork(2) children (srvworkers) keep
 * one tracker with the parent and each other and a ticket accepted for
 * 0-RTT in one worker is a replay in all. Call before forking; a second
 * call is a no-op.
 * @return 1 once the tracker is shared, 0 if the mapping failed (the
 *   tracker then stays per-process). */
int sdrv_zerortt_share(void);

/** RFC 9846 8.2: open this process's 0-RTT recording window at secs (epoch
 * seconds) instead of at the first sdrv_init; for ZERORTT_SEEN_LIVE_SECS
 * after it opens, 0-RTT on a ticket issued before it is refused.
 * @param secs epoch seconds the server started recording. */
void sdrv_zerortt_set_started(u64 secs);

/** RFC 9846 4.2.4 / 4.1: build the HelloRetryRequest (requesting x25519,
 * this driver's only supported group) into out, fold it into the
 * transcript, and arm ClientHello2 handling: sdrv_recv_client_hello.
 * Must only be called when sdrv_hrr_pending is 1 (right after the
 * ClientHello1 that triggered it, before anything else touches the
 * transcript).
 * @param s driver state
 * @param out receives the HelloRetryRequest message bytes
 * @return 1 on success, 0 if out is too small. */
int sdrv_build_hrr(sdrv* s, wired_obuf* out);

/** RFC 9001 8.2 / RFC 9000 20.1: the CRYPTO_ERROR recorded by the last
 * sdrv_recv_client_hello call, or 0 if it succeeded.
 * @param s driver state
 * @return the CRYPTO_ERROR code (0x0100 | TLS alert), or 0. */
u64 sdrv_last_error(const sdrv* s);

/** Destination for sdrv_build_server_flight: sh receives the
 * ServerHello, hs the EncryptedExtensions || [CertificateRequest] ||
 * Certificate || CertificateVerify || Finished flight (CertificateRequest
 * only under client authentication, sdrv_set_client_auth). */
typedef struct {
  wired_obuf* sh; /**< receives the ServerHello */
  wired_obuf* hs; /**< receives EncryptedExtensions ||
                   * [CertificateRequest] || Certificate ||
                   * CertificateVerify || Finished */
} sdrv_flight_out;

/** RFC 9846 4.5: build the full server flight into out->sh / out->hs.
 * Derives the handshake secret over the real ECDHE.
 * @param s driver state
 * @param server_random the 32-byte ServerHello.random
 * @param out destination buffers for the ServerHello and handshake flight
 * @return 1 on success, 0 if a buffer is too small. */
int sdrv_build_server_flight(
    sdrv* s, const u8* server_random, const sdrv_flight_out* out);

/** Point *secret at the derived Handshake Secret (verification aid).
 * @param s driver state
 * @param secret receives a pointer to the internal Handshake Secret
 * @return 1 if build_server_flight has run, 0 otherwise. */
int sdrv_handshake_secret(const sdrv* s, const u8** secret);

/** RFC 9846 4.3.10 / RFC 9001 4.6.1: the 0-RTT packet-protection keys
 * (client_early_traffic_secret's key/iv/hp), derived by
 * sdrv_recv_client_hello over the accepted PSK and the raw ClientHello
 * bytes when early_data_accepted is 1.
 * @param s driver state (sdrv_recv_client_hello must have run)
 * @param out receives the 0-RTT key/iv/hp
 * @return 1 if early_data_accepted, 0 otherwise (out untouched). */
int sdrv_early_keys(const sdrv* s, initial_keys* out);

/** RFC 9001 4.9.3: zero the cached 0-RTT keys and mark them unusable once
 * the connection has switched to 1-RTT keys; sdrv_early_keys returns 0
 * afterwards while early_data_accepted keeps recording that 0-RTT was
 * used. Idempotent.
 * @param s driver state */
void sdrv_discard_early_keys(sdrv* s);

/** RFC 9846 F.1: wipe the ECDHE private key and the shared secret once the
 * handshake is complete; nothing reads them afterwards. Idempotent.
 * @param s driver state */
void sdrv_discard_ecdhe(sdrv* s);

#endif
