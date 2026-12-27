#ifndef WIRED_SERVER_SERVER_H
#define WIRED_SERVER_SERVER_H

#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "common/profile/path_slots.h"
#include "tls/handshake/core/sdrv/sdrv.h"
#include "tls/handshake/roles/srvfin/complete.h"
#include "tls/keys/kuswitch/twogen.h"
#include "tls/keys/xkeys/xkeys.h"
#include "transport/conn/loop/crecv/collect.h"
#include "transport/io/socket/io/udp.h"

/** @file
 * RFC 9001 4 / 4.1.2, RFC 9846 4 / 4.5.3, RFC 9000 7: server-side handshake
 * orchestrator, the symmetric peer of client. Drives the verified parts
 * (sdrv folds the ClientHello and emits the server flight; srvfin verifies the
 * client Finished and, only on success, advances to Master, installs the 1-RTT
 * key set and confirms) to handshake confirmation and HANDSHAKE_DONE.
 *
 * All policy lives in those layers; the server wires them and gates 1-RTT
 * promotion on a verified client Finished. The data path (wired_server_feed)
 * is socket-free so it can be driven by buffer injection without a socket. */

/** Capacity of a server flight buffer in octets. */
#define WIRED_SERVER_FLIGHT_MAX 2048
/** Capacity of the raw handshake transcript buffer in octets: ClientHello +
 * ServerHello + the server Handshake flight, sized past
 * quic-interop-runner's deliberately inflated 9-cert amplificationlimit
 * chain (~10KB flight) with headroom. Under client authentication the
 * client's Certificate and CertificateVerify join it: with a typical
 * ~4 KB server flight that leaves ~11 KB for the client chain, and a
 * client Certificate that does not fit is refused with bad_certificate.
 * A truncated transcript silently desyncs server_srv_verify_finished's hash
 * from the client's real one, so every client Finished fails and the server
 * goes silent (RFC 9846 4.1/4.5.3). */
#define WIRED_SERVER_TRANSCRIPT_MAX 16384
/** Capacity of one received UDP datagram in octets. */
#define WIRED_SERVER_DATAGRAM_MAX 1500

/** Handshake phases of the orchestrator (wired_server.phase). */
enum {
  WIRED_SERVER_HS_INITIAL = 0, /**< awaiting the ClientHello */
  WIRED_SERVER_HS_CH_RECVD,    /**< ClientHello folded, flight not sent */
  WIRED_SERVER_HS_FLIGHT_SENT, /**< server flight sent, Handshake key ready */
  WIRED_SERVER_HS_CONFIRMED    /**< client Finished verified, 1-RTT armed */
};

/** Server-side handshake orchestrator state, initialized by
 * wired_server_init. The CRYPTO reassembly's backing memory (crecv_mem)
 * lives here and is passed to each crecv_* call; crecv holds no pointer.
 * views: keylog_path=own|caller */
typedef struct {
  i64          fd;    /**< UDP socket; <0 until a socket is opened */
  sockaddr     peer;  /**< the client's UDP address (set by pump) */
  sdrv         sdrv;  /**< server-side TLS handshake driver */
  keysched     sched; /**< RFC 9846 7.1 order-driven key schedule */
  keyset       keys;  /**< per-protection-level QUIC key sets */
  srvfin_state fin;   /**< client-Finished verification state */
  crecv        crecv; /**< CRYPTO reassembly over crecv_mem */
  u8           crecv_mem[2 * CRECV_BUF]; /**< crecv backing memory */
  int          phase;                    /**< WIRED_SERVER_HS_* */
  int          hs_done_sent; /**< HANDSHAKE_DONE emitted (at most once) */
  u8  tr[WIRED_SERVER_TRANSCRIPT_MAX]; /**< raw handshake transcript bytes */
  usz tr_len;                /**< bytes through the latest folded message */
  usz tr_through_sh;         /**< transcript length through ServerHello */
  usz tr_through_flight;     /**< transcript length through server Finished */
  usz tr_through_client_fin; /**< RFC 9846 4.7.1/7.1: transcript length
                              * through the verified client Finished --
                              * ClientHello..client Finished, exactly what
                              * resumption_secret is derived over.
                              * 0 until WIRED_SERVER_HS_CONFIRMED. */
  /** RFC 9846 7.1 resumption_secret (Hash.length bytes), derived at
   * confirmation so the Main Secret can be wiped (F.1). */
  u8 res_secret[TLS_HASH_MAX];
  u8 client_random[32]; /**< ClientHello.random (RFC 9846 4.2.2), recorded by
                         * wired_server_recv_initial for keylog lines */
  const char*    keylog_path; /**< NSS key log file path, or 0 to disable */
  kuswitch_state ku; /**< RFC 9001 6: CLIENT_AP (peer-driven, recv-side)
                      * 1-RTT key generations */
  u8 ku_secret[TLS_HASH_MAX];      /**< current generation's client_ap secret,
                                    * needed to derive the next generation */
  kuswitch_state ku_send;          /**< RFC 9001 6.2: SERVER_AP (send-side)
                                    * generations, kept in lockstep with ku so a
                                    * confirmed peer update also advances what
                                    * this endpoint seals with */
  u8 ku_send_secret[TLS_HASH_MAX]; /**< current generation's server_ap
                                    * secret */
  int ku_seeded; /**< 1 once ku/ku_send hold real generation-0 keys */
  /** RFC 9001 6.3: the next receive generation's keys, derived ahead of
   * time (at seeding and after every rotation) so an apparent Key Update
   * costs one AEAD attempt, never an on-demand HKDF. */
  initial_keys ku_next;
  /** The client_ap secret of ku_next, adopted when it rotates in. */
  u8 ku_next_secret[TLS_HASH_MAX];
  /** The 1-RTT keys expanded for AES-NI, so no packet re-runs the AES key
   * schedule: kx_send for ku_send.cur, kx_recv[0..2] for ku.cur, ku.old and
   * ku_next. Brought in line with those keys before each use (xkeys_sync),
   * which also covers every rotation. */
  xkeys kx_send;
  /** See kx_send. */
  xkeys kx_recv[3];
  /** RFC 9001 6.5: lowest and highest packet number opened under ku.cur on
   * each path slot (all ones and 0 while there is none) -- an old-phase packet
   * below ku_cur_lo is a delayed one (old keys), above ku_cur_hi a Key Update
   * (ku_next). RFC 10069 2.5: numbers of two paths are never compared. */
  u64 ku_cur_lo[WIRED_PATH_SLOTS];
  /** See ku_cur_lo. */
  u64 ku_cur_hi[WIRED_PATH_SLOTS];
  /** RFC 9001 6.4 / 6.6: KEY_UPDATE_ERROR or AEAD_LIMIT_REACHED latched by
   * the 1-RTT receive/seal path for the caller to close with; 0 = none. */
  u64 ku_error;
  /** RFC 9001 6.6: 1-RTT packets sealed under ku_send's current generation,
   * on all paths together (RFC 10069 7.3); reset on every rotation, drives
   * the confidentiality-limit Key Update. */
  u64 ku_send_count;
  /** RFC 9001 6.1: lowest packet number sealed under ku_send's current
   * generation on each path slot; all ones from a rotation until the first
   * such packet. */
  u64 ku_send_lo_pn[WIRED_PATH_SLOTS];
  /** RFC 9001 6.5: 1 from a send-side rotation until the run loop has seen
   * an ACK of a packet sealed under the new keys and three PTOs after it;
   * no self-initiated Key Update while set. */
  int ku_wait;
  /** RFC 9001 6.5: the send generation whose first ACK the run loop has
   * seen, and the monotonic ms it saw it at -- the start of the three PTOs
   * that end ku_wait. */
  u64 ku_acked_gen;
  /** See ku_acked_gen. */
  u64 ku_acked_at_ms;
  /** RFC 9001 6.6: received 1-RTT packets that failed to open under any
   * retained generation, toward the AEAD integrity limit. */
  u64 ku_auth_fail;
  /** RFC 9369 4.1: 1 once a Handshake packet (always in the negotiated
   * version) opened; from then on original-version Initials are dropped,
   * until then they still open under the original version's keys. */
  int hs_rx_seen;
  /** RFC 9000 17.4: spin bit of the highest-numbered 1-RTT packet received,
   * which the server reflects on its own 1-RTT packets. The three spin
   * members are per path slot. */
  int spin_rx[WIRED_PATH_SLOTS];
  /** RFC 9000 17.4: 1 when the random draw (1 in 8) for the current path
   * and peer ID disabled spin participation (drawn at wired_server_init,
   * re-drawn by srvrun_path_move). */
  int spin_off[WIRED_PATH_SLOTS];
  /** RFC 9000 17.4: the random spin value sent while spin_off, drawn with
   * it once per path / peer ID. */
  int spin_rand[WIRED_PATH_SLOTS];
  /** RFC 10069 2.4: the path slot and path ID of the 1-RTT packet about to be
   * opened (rx) and sealed (tx), written by the packet loop just before; 0
   * during the handshake and without multipath. */
  u8 rx_slot;
  /** See rx_slot. */
  u8 tx_slot;
  /** See rx_slot. */
  u32 rx_path_id;
  /** See rx_slot. */
  u32 tx_path_id;
  /** RFC 9287 3.1: per-connection random seed the greased QUIC Bit of each
   * 1-RTT packet is drawn from. */
  u64 grease_seed;
  /** RFC 9846 4 / 4.5.3: the CRYPTO_ERROR (RFC 9000 20.1) a handshake
   * message latched for the caller to close the connection with --
   * unexpected_message for one of the wrong type or phase, decrypt_error
   * for a client Finished that does not verify -- or PROTOCOL_VIOLATION
   * for CRYPTO past an earlier level's end (RFC 9001 4.1.3). 0 = none
   * (wired_server_hs_error). */
  u64 hs_error;
  /** Handshake CRYPTO stream bytes already consumed (the verified client
   * Finished): a retransmission of them is no new message. */
  usz hs_rx_used;
  /** Initial CRYPTO stream bytes the accepted ClientHello(s) spanned:
   * Initial CRYPTO data past this is a further handshake message. */
  usz ini_rx_end;
  /** RFC 9846 4.5.1: offset in tr of the client's end-entity certificate
   * DER (meaningful when peer_cert_len is non-zero). */
  usz peer_cert_off;
  /** Length of that certificate; 0 = the client sent none. */
  usz peer_cert_len;
  /** RFC 9846 4 / A.2: the next client handshake message the server waits
   * for once its flight is out (SRV_WAIT_*): Certificate, then
   * CertificateVerify, then Finished under client authentication, only
   * Finished otherwise. */
  int hs_wait;
  /** RFC 9846 6.2: 1 once a handshake message latched an alert; no
   * further handshake message is processed on this connection. */
  int hs_aborted;
  /** RFC 5280 6.1.3 (a)(2): the clock (YYYYMMDDHHMMSS, 0 = unreadable,
   * which fails closed) client certificates are judged at;
   * wired_server_init sets clock_ymdhms. */
  u64 (*cauth_clock)(void);
} wired_server;

/** server_priv_x25519/server_pub_x25519 are this connection's ephemeral
 * X25519 pair, copied into the driver. The caller passes a fresh pair per
 * connection; srvboot draws one with rng_bytes for every accepted
 * connection (RFC 9846 4.3.8: a key share is never reused). The driver
 * wipes its copy when the handshake completes. cert_seed is the ECDSA
 * P-256 signing scalar (big-endian). chain/chain_count, when
 * non-empty, are an externally issued certificate chain (leaf first, views
 * the caller keeps alive through the handshake) to send verbatim instead of a
 * self-signed certificate; chain NULL or chain_count 0 keeps the driver's
 * default of building its own self-signed P-256 end-entity certificate from
 * cert_seed (sdrv). */
typedef struct {
  const u8* server_priv_x25519; /**< X25519 private, 32 bytes */
  const u8* server_pub_x25519;  /**< X25519 public, 32 bytes */
  /** ECDSA P-256 signing scalar: non-null, 32 bytes, big-endian,
   * 1 <= d <= n-1 (FIPS 186-5 6.4.1). Out of range, no certificate or
   * CertificateVerify is produced and full handshakes fail (PSK resumption,
   * which sends neither, is unaffected). */
  const u8* cert_seed;
  /** optional: external chain, leaf first. It must meet the chain policy
   * in wired_certreload_load's doc (RFC 9846 4.5.1.2), including a P-256
   * leaf whose key is cert_seed's; wired_server_run and
   * wired_certreload_load enforce it, wired_server_init does not check. */
  const wired_span* chain;
  usz               chain_count; /**< entries in chain; 0 = self-signed */
  /** RFC 5280 4.2.1.6: see wired_srvboot_id.san_ipv4's doc -- threaded here
   * to sdrv's self-signed certificate builder. 0 to omit. */
  const u8* san_ipv4;
  /** RFC 5280 4.1.2.5.1: see wired_srvboot_id.now_secs's doc -- threaded here
   * to sdrv's self-signed certificate builder. 0 to keep the fixed
   * 2020-2030 window (tests only). */
  u64 now_secs;
  /** RFC 9846 4.7.1: this server's session-ticket encryption key
   * (TICKET_KEY_LEN bytes), or 0 to disable session resumption --
   * threaded straight to sdrv_init_in.ticket_key, see its doc. */
  const u8* ticket_key;
} wired_server_init_in;

/** Initialize the orchestrator with the server key material. No socket is
 * opened.
 * @param s the orchestrator to initialize
 * @param in the server key material */
void wired_server_init(wired_server* s, const wired_server_init_in* in);

/** RFC 9000 7.3: record the DCID of the client's first Initial (the ODCID the
 * server echoes) and the server's source connection id (ISCID) so the
 * EncryptedExtensions transport parameters carry the real connection ids. Must
 * be called before build_flight.
 * @param s the orchestrator to record on
 * @param odcid the DCID of the client's first Initial
 * @param iscid the server's source connection id
 * @return 1 ok, 0 if either length exceeds 20. */
int wired_server_set_cids(wired_server* s, wired_span odcid, wired_span iscid);

/** Override the advertised transport-parameter limits (RFC 9000 18.2);
 * a zero field keeps its built-in default. Call before the flight is built.
 * @param s the server
 * @param max_data initial_max_data in bytes (0 = default)
 * @param max_streams_bidi initial_max_streams_bidi (0 = default)
 * @param max_streams_uni initial_max_streams_uni (0 = default); advertise
 *   only what the receive side's slot capacity actually backs (RFC 9000
 *   4.6 lockstep -- see stp_limits.max_streams_uni)
 * @param max_datagram_frame_size max_datagram_frame_size (RFC 9221 3), 0 =
 *   not advertised (no default: opt in once DATAGRAM delivery is wired) */
void wired_server_set_limits(
    wired_server* s,
    u64           max_data,
    u64           max_streams_bidi,
    u64           max_streams_uni,
    u64           max_datagram_frame_size);

/** RFC 9000 10.1 / RFC 9308 10: this connection's negotiated idle timeout
 * in ms -- the minimum of the max_idle_timeout this server advertises and
 * the client's (a 0 / absent value imposes no limit). Before the
 * ClientHello is processed it is the server's own value.
 * @param s the server
 * @return the negotiated idle timeout in ms, 0 = none */
u64 wired_server_idle_timeout_ms(const wired_server* s);

/** RFC 9001 6.3: derive s->ku_next (and its secret) from the current
 * receive generation's secret, and reset the current generation's packet
 * number range. Called at seeding and right after every receive rotation.
 * @param s the server */
void server_ku_derive_next(wired_server* s);

/** Advertise this 16-byte stateless_reset_token (RFC 9000 10.3.1/18.2) for
 * the server's handshake SCID in the transport parameters. Derive it from a
 * restart-stable secret (sreset_key_derive + sreset_token) so a
 * rebooted server can still produce it. Call before the flight is built;
 * never calling it simply omits the TP.
 * @param s the server
 * @param token the 16-byte token */
void wired_server_set_reset_token(wired_server* s, const u8 token[16]);

/** Set the NSS key log file path (SSLKEYLOGFILE format); 0 disables (the
 * default). When set, wired_server_feed appends, once the client Finished
 * verifies, CLIENT_EARLY_TRAFFIC_SECRET (only if 0-RTT was accepted),
 * CLIENT_/SERVER_HANDSHAKE_TRAFFIC_SECRET, CLIENT_/SERVER_TRAFFIC_SECRET_0
 * and EXPORTER_SECRET lines (RFC 9846 7.1 secrets).
 * @param s the orchestrator to configure
 * @param path NUL-terminated key log file path, or 0 to disable */
void wired_server_set_keylog_path(wired_server* s, const char* path);

/** RFC 9846 4.1: fold a received ClientHello (TLS handshake message bytes)
 * into the transcript, recording ClientHello.random (bytes [4,36) of ch_msg:
 * legacy_version(2) precedes it, RFC 9846 4.2.2) for later keylog lines.
 * Advances INITIAL -> CH_RECVD.
 * @param s the orchestrator to advance
 * @param ch_msg the ClientHello handshake message bytes
 * @param ch_len length of ch_msg in octets
 * @return 1 on success, 0 if the message is not a usable ClientHello or out
 *   of phase. */
int wired_server_recv_initial(wired_server* s, const u8* ch_msg, usz ch_len);

/** RFC 9846 4.2.4: emit the HelloRetryRequest a just-received ClientHello1
 * without a usable (x25519) key_share owes, and restart the raw transcript
 * as message_hash(ClientHello1) || HRR (RFC 9846 4.1). The phase stays
 * HS_INITIAL: the retried ClientHello2 re-enters wired_server_recv_initial.
 * Only valid while sdrv_hrr_pending; a second HRR is never produced
 * (ClientHello2 still without a share is rejected instead).
 * @param s the orchestrator holding the HRR-bound ClientHello1
 * @param out receives the HelloRetryRequest handshake message bytes
 * @return 1 on success, 0 when no HRR is pending or building failed. */
int wired_server_build_hrr(wired_server* s, wired_obuf* out);

/** RFC 9846 4.5 / RFC 9001 4: build the server flight (ServerHello into
 * out->sh, EncryptedExtensions||[CertificateRequest]||Certificate||
 * CertificateVerify||Finished into out->hs, the CertificateRequest only
 * under client authentication) and derive the Handshake key. Only valid
 * after the ClientHello was received. Advances CH_RECVD -> FLIGHT_SENT.
 * @param s the orchestrator to advance
 * @param server_random the ServerHello.random, 32 bytes
 * @param out receives the ServerHello and the Handshake-level flight
 * @return 1 on success, 0 otherwise. */
int wired_server_build_flight(
    wired_server* s, const u8* server_random, const sdrv_flight_out* out);

/** RFC 9846 4.5.3 / RFC 9001 4.1.2: drive the handshake with one received
 * Handshake-packet CRYPTO payload (socket-free injection). Reassembles the
 * client's messages -- under client authentication its Certificate and
 * CertificateVerify first (RFC 9846 4.5.1 / 4.5.2), then the Finished --
 * verifies each, and ONLY on a verified Finished advances to Master,
 * installs the 1-RTT key set and confirms (FLIGHT_SENT -> CONFIRMED). A
 * forged message promotes nothing: it latches an alert in hs_error, as
 * does CRYPTO data past the reassembly buffer (CRYPTO_BUFFER_EXCEEDED,
 * RFC 9000 7.5).
 * @param s the orchestrator to advance
 * @param crypto_payload one Handshake-packet CRYPTO payload
 * @param len length of crypto_payload in octets
 * @return 1 if it advanced the handshake, 0 otherwise. */
int wired_server_feed(wired_server* s, const u8* crypto_payload, usz len);

/** RFC 9846 4 / RFC 9001 4.1.3: route one opened packet's frames by its
 * encryption level before they reach wired_server_feed. Handshake: passed
 * on until confirmed; after that, CRYPTO data past the consumed client
 * Finished latches PROTOCOL_VIOLATION. Initial: never passed on (the
 * ClientHello was taken at boot); CRYPTO data past the accepted
 * ClientHello(s) latches PROTOCOL_VIOLATION. 1-RTT: a client sends no
 * handshake message there, so any CRYPTO frame latches unexpected_message
 * and the packet is not passed on.
 * @param s the orchestrator
 * @param level LEVEL_INITIAL, LEVEL_HANDSHAKE or LEVEL_ONERTT
 * @param payload the packet's opened frames
 * @return 1 to dispatch the payload, 0 to drop it. */
int wired_server_crypto_level_ok(
    wired_server* s, int level, wired_span payload);

/** The CRYPTO_ERROR a handshake message latched (see wired_server.hs_error),
 * cleared by the read so the caller closes once.
 * @param s the orchestrator
 * @return the error code, or 0 when none is pending. */
u64 wired_server_take_hs_error(wired_server* s);

/** RFC 9001 4.1.2 / RFC 9000 19.20: write the HANDSHAKE_DONE frame, at most
 * once and only after confirmation.
 * @param s the orchestrator to emit from
 * @param out receives the HANDSHAKE_DONE frame
 * @return 1 and sets out->len, or 0 if not confirmed, already sent, or
 *   out->cap is 0. */
int wired_server_handshake_done(wired_server* s, wired_obuf* out);

/** 1 once the client Finished verified and the handshake is confirmed.
 * @param s the orchestrator to inspect
 * @return 1 once the client Finished verified and the handshake is
 *   confirmed. */
int wired_server_is_confirmed(const wired_server* s);

/** RFC 9846 4.5.1 / RFC 9001 4.4: the client's end-entity certificate DER,
 * once the handshake is confirmed under client authentication and the
 * client proved possession of its key (CertificateVerify). A view into the
 * connection's transcript, valid while s lives.
 * @param s the orchestrator to inspect
 * @param out receives the leaf certificate DER
 * @return 1 with out set, 0 before confirmation or when no certificate was
 *   verified (client authentication off, or optional and none sent). */
int wired_server_peer_cert(const wired_server* s, wired_span* out);

/** RFC 9001 4.6.1 / 9.2: whether the client's 0-RTT early data was accepted
 * on this connection (the ticket was on its first use and its binder
 * verified). Stays 1 after the 0-RTT keys are discarded at confirmation,
 * so the application can apply its replay policy to what arrived early.
 * @param s the orchestrator to inspect
 * @return 1 if early data was accepted, 0 otherwise. */
int wired_server_early_data_used(const wired_server* s);

/** Derive and install the server's 1-RTT send keys before the client
 * Finished arrives (0.5-RTT, RFC 9001 4.9 / RFC 9846 7.1): the application
 * traffic secrets depend only on the transcript through the server
 * Finished, so they are available the moment the flight is built. Does not
 * confirm the handshake; the confirm-time derivation over the same
 * transcript is unaffected. Idempotent.
 * @param s the orchestrator whose flight has been built
 * @return 1 with the 1-RTT send keys available, 0 before the flight (no
 *   transcript to derive from). */
int wired_server_early_send_keys(wired_server* s);

/** RFC 9846 4.7.1/7.1: resumption_secret = Derive-Secret(Main
 * Secret, "res master", ClientHello..client Finished) -- the secret a
 * NewSessionTicket must actually carry (RFC 9846 4.7.1: "The ticket itself
 * is an opaque label... the PSK associated with the ticket is computed as...
 * resumption_secret"). Only meaningful once wired_server_is_
 * confirmed (the client Finished must have verified first); returns 0
 * (leaving out untouched) before that.
 * @param s the confirmed orchestrator to derive from
 * @param out receives the Hash.length-byte resumption_secret (32,
 *   or 48 under TLS_AES_256_GCM_SHA384); size it TICKET_SECRET_LEN
 * @return 1 on success, 0 if s is not yet confirmed. */
int wired_server_resumption_secret(const wired_server* s, u8* out);

/** Close the UDP socket and wipe the key schedule's retained secrets
 * (RFC 9846 F.1.4: the exporter_secret is erased at teardown).
 * @param s the orchestrator whose socket to close */
void wired_server_close(wired_server* s);

#endif
