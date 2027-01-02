#ifndef WIRED_SRVBOOT_SRVBOOT_H
#define WIRED_SRVBOOT_SRVBOOT_H

#include "app/http3/server/srvloop/srvloop.h"
#include "common/bytes/span/span.h"
#include "tls/handshake/roles/server/server.h"
#include "transport/conn/loop/crecv/collect.h"
#include "transport/packet/header/packet/header.h"

/** @file
 * RFC 9000 17.2 / RFC 9001 5 / RFC 9846 4.5: cold-start a server connection
 * from a client Initial datagram. The symmetric partner of
 * wired_srvloop_step: srvloop_step drives the live connection, this bootstraps
 * it. Both are socket-free (buffer in, sealed replies out) so the SDK core
 * stays kernel-free; the caller does the UDP send. */

/** The fixed server identity a bootstrap needs: the ECDSA P-256 signing
 * scalar the server builds its end-entity certificate from, the server's
 * source connection id (written in every reply), and the ServerHello random.
 * chain/chain_count, when non-empty, are an externally issued certificate
 * chain (leaf first) to send instead of a self-signed certificate. All views;
 * the caller keeps them alive for the call. The connection's ECDHE key share
 * and ServerHello.random are drawn fresh from the CSPRNG per connection
 * (RFC 9846 4.3.8); random never keys a handshake.
 * views: cert_seed=own|caller,
 * scid=own|caller, random=own|caller, chain=own|caller, san_ipv4=own|caller,
 * retry_odcid=own|caller, ticket_key=own|caller, pref_v4=own|caller,
 * pref_v6=own|caller, raw_alpns=own|caller, reset_seed=own|caller */
typedef struct {
  /** ECDSA P-256 signing scalar: non-null, 32 bytes, big-endian,
   * 1 <= d <= n-1 (FIPS 186-5 6.4.1). Out of range, no certificate or
   * CertificateVerify is produced and full handshakes fail (PSK resumption,
   * which sends neither, is unaffected). */
  const u8* cert_seed;
  const u8* scid;     /**< server source connection id */
  u8        scid_len; /**< scid length in octets, at most 20 */
  const u8* random;   /**< ServerHello.random, 32 bytes */
  /** optional: external chain, leaf first. It must meet the chain policy
   * in wired_certreload_load's doc (RFC 9846 4.5.1.2), including a P-256
   * leaf whose key is cert_seed's; wired_server_run and
   * wired_certreload_load enforce it, wired_server_init does not check. */
  const wired_span* chain;
  usz               chain_count; /**< entries in chain; 0 = self-signed */
  u64               max_data; /**< advertised initial_max_data; 0 = default */
  /** advertised initial_max_streams_bidi; 0 = default. A WebTransport session's
   * CONNECT stream uses one for as long as the session lives. */
  u64 max_streams_bidi;
  u64 max_datagram_frame_size; /**< advertised max_datagram_frame_size
                                * (RFC 9221 3); 0 = not advertised (no
                                * default -- opt in once DATAGRAM delivery is
                                * wired end-to-end) */
  /** RFC 9000 10.1 / RFC 9308 10: the max_idle_timeout this server
   * advertises, in ms; 0 = the 30 s default. A connection idles out after
   * the smaller of this and the client's value (wired_server_idle_timeout_
   * ms), but never before three PTOs. */
  u64 idle_timeout_ms;
  /** RFC 5280 4.2.1.6: 4-byte IPv4 address (network byte order) added to the
   * self-signed certificate's Subject Alternative Name as an iPAddress
   * entry, alongside the fixed dNSName=localhost -- a browser validating a
   * WebTransport connection to a bare IP literal checks this entry (RFC 9110
   * 4.3.5), not just the serverCertificateHashes-pinned hash. 0 to omit
   * (dNSName=localhost only, the pre-existing behavior). Ignored when
   * chain_count > 0 (an external chain's own SAN is used as-is). */
  const u8* san_ipv4;
  /** RFC 5280 4.1.2.5.1: UNIX epoch seconds the self-signed certificate's
   * validity window is anchored to (notBefore = now_secs, notAfter =
   * now_secs + 14 days -- the W3C WebTransport spec's
   * serverCertificateHashes pinning rejects any cert whose validity window
   * exceeds 14 days). Pass wired_clock_epoch_secs() for a real deployment; 0
   * keeps a fixed 2020-2030 window (tests only -- that window is far outside
   * 14 days and will fail serverCertificateHashes validation in a browser).
   * Ignored when chain_count > 0. */
  u64 now_secs;
  /** RFC 9000 7.3 after a Retry: the true original DCID (recovered from the
   * validated Retry token) to advertise as
   * original_destination_connection_id; when set, the accepted Initial's own
   * header DCID (the Retry's SCID) is advertised as
   * retry_source_connection_id. 0/0 on the normal no-Retry path. */
  const u8* retry_odcid;
  /** Bytes at retry_odcid; 0 = no Retry preceded this accept. */
  u8 retry_odcid_len;
  /** RFC 9846 4.7.1: this server's session-ticket key seed
   * (TICKET_KEY_LEN bytes), or 0 to disable session resumption. The
   * per-epoch ticket keys derive from it (tls/keys/keyring/keyring.h):
   * the current epoch's key reaches wired_server_init_in.ticket_key and
   * the previous epoch's sdrv_set_ticket_key_prev. */
  const u8* ticket_key;
  /** RFC 9000 9.6: the preferred_address this server advertises -- both
   * addresses in network byte order, ports in host byte order. pref_v4 == 0
   * disables the parameter (the default). The migration CID and its token
   * come from the connection's own spare CID (issued by the runner), not
   * from here. */
  const u8* pref_v4;      /**< 4 bytes, or 0 for no preferred_address */
  const u8* pref_v6;      /**< 16 bytes; required when pref_v4 is set */
  u16       pref_v4_port; /**< port of pref_v4 */
  u16       pref_v6_port; /**< port of pref_v6 */
  /** RFC 7301 3.2 / draft-ietf-moq-transport-22 6.1.2: raw-QUIC application
   * ALPN ids this server also selects, space-separated in this server's
   * preference order (e.g. "moqt-22 moqt-19 moqt-18"), all preferred over
   * h3 and hq-interop, or 0 to select only h3 and hq-interop (the
   * default). One port serves WebTransport and native QUIC.
   * Must name neither h3 nor hq-interop. The negotiated id is kept as a
   * view into it for the connection's lifetime, so a caller that boots
   * connections itself keeps it alive; wired_server_run copies it at start
   * (srvrun_own_config). */
  const char* raw_alpns;
  /** RFC 7301 3.2: 1 selects ALPN in the client's preference order instead
   * of this server's (raw_alpns in order, then h3, then hq-interop; 0, the
   * default). For interop peers that speak their first offer whatever the
   * server selected (sdrv_set_alpn_client_order). */
  int alpn_client_order;
  /** RFC 9000 10.3: the 32-byte secret stateless-reset tokens derive from,
   * or 0 to use cert_seed. wired_srvrun_serve_env pins it to a copy of the
   * start-time seed salted with the worker's index (RFC 9000 10.3.2), so a
   * certificate reload (which rewrites cert_seed in place) never changes a
   * token a live connection was already given, and no worker can build a
   * reset for a CID another worker issued. In the non-XDP fork/threads
   * modes no CID steering exists, so such a reset is only valid when the
   * packet lands on the worker with the same index. */
  const u8* reset_seed;
  /** RFC 9846 Appendix F.5: 1 to accept 0-RTT (early data) on resumed
   * connections and advertise it in issued tickets; 0 (the default)
   * resumes as 1-RTT only. 0-RTT data is replayable (RFC 9846 8): enable
   * it only when the application's early requests are safe to replay.
   * Needs ticket_key. */
  int early_data;
  /** RFC 9308 13: the QUIC versions this server accepts, as
   * WIRED_VERSIONS_V1 / WIRED_VERSIONS_V2 bits; 0 (the default) accepts
   * both. An Initial of any other version gets Version Negotiation, and
   * compatible version negotiation (RFC 9368) only picks from this set. */
  u32 versions;
  /** RFC 9368 2.3: the versions, as WIRED_VERSIONS_* bits, this server
   * moves a connection to when the client lists one in its Available
   * Versions (v2 before v1; only versions it also accepts). A set bit
   * moves the connection to that version in either direction (v1 to v2
   * or v2 to v1, RFC 9369 4: the two are mutually compatible). 0 (the
   * default) keeps every connection in the client's Chosen Version, so a
   * client that starts in v1 can resume and send 0-RTT on its next v1
   * connection (RFC 9369 5: tickets belong to the version they were
   * issued in). */
  u32 prefer_versions;
  /** RFC 9846 4.4.2 / 4.5.1.3: WIRED_CLIENT_AUTH_OFF (0, the default),
   * _OPTIONAL or _REQUIRED. Not off: every full handshake sends a
   * CertificateRequest and verifies the client's chain against client_ca
   * (clientAuth purpose, current clock); session resumption, 0-RTT and
   * session tickets are refused. Required closes a client that sends no
   * certificate with certificate_required. */
  int client_auth;
  /** The trust store client certificates must chain to; required when
   * client_auth is not off (the connection's init fails without it). Not
   * copied: keep it alive while connections are served. */
  const castore* client_ca;
  /** RFC 10069 (Multipath QUIC): how many paths a connection may have at a
   * time, path IDs 0 to max_paths - 1 at first. 0 (the default) and 1 leave
   * the extension off, and nothing on the wire changes. Above that it is
   * offered to every client; one that does not ask for it is served as before.
   * At most WIRED_PATH_SLOTS (4; 1 in a build that has only one): a run refuses
   * more. More than 1 with AF_XDP needs a scid_len of 5 or more, and an
   * interface with one IP address of each family. The client opens the paths;
   * which one carries data is wired_srvrun_opt.path_policy. */
  u32 max_paths;
  /** RFC 9287 3: 1 leaves the grease_quic_bit transport parameter out, so a
   * client keeps the QUIC Bit of every packet set; 0 (the default)
   * advertises it. A run with wired_srvrun_opt.on_udp sets it itself: the
   * bit is what tells QUIC from the other protocols on the port (RFC 9443
   * 3). */
  int no_grease_quic_bit;
} wired_srvboot_id;

/** RFC 9000 17.2: 1 if dg is a long-header Initial datagram (a Handshake or
 * short-header packet is the live connection continuing, not a new Initial).
 * @param dg the datagram bytes as received from the socket
 * @param len length of dg in octets
 * @return 1 if dg is a long-header Initial datagram, 0 otherwise */
int wired_srvboot_is_initial(const u8* dg, usz len);

/** The stateless-reset secret id's tokens derive from: id->reset_seed when
 * set, else id->cert_seed.
 * @param id the server identity
 * @return 32 bytes */
const u8* srvboot_reset_seed(const wired_srvboot_id* id);

/** The static reset key id's stateless-reset tokens and packets derive
 * from -- the one seed -> key step the handshake's token, the
 * NEW_CONNECTION_ID/preferred_address tokens and the reset packet itself
 * all share (RFC 9000 10.3.2).
 * @param id the server identity whose seed to derive from
 * @param key out: SRESET_KEY (32) bytes */
void srvboot_reset_key(const wired_srvboot_id* id, u8* key);

/** The stateless-reset token for cid under id's static reset key --
 * reproducible from the CID alone, so the reset later built for it matches
 * what the peer stored (RFC 9000 10.3.2).
 * @param id the server identity whose key to derive
 * @param cid the connection ID the token is advertised for
 * @param len cid's length in bytes
 * @param token out: SRESET_TOKEN (16) bytes */
void srvboot_reset_token(
    const wired_srvboot_id* id, const u8* cid, u8 len, u8* token);

/** RFC 9000 17.2.3: 1 if dg is a long-header 0-RTT datagram. Read before any
 * key exists to open it with -- only the type bits are needed, same scope
 * as wired_srvboot_is_initial's own byte0-vs-version read.
 * @param dg the datagram bytes as received from the socket
 * @param len length of dg in octets
 * @return 1 if dg is a long-header 0-RTT datagram, 0 otherwise */
int wired_srvboot_is_zerortt(const u8* dg, usz len);

/** The server orchestrator and its HTTP/3 loop, freshly cold-started by
 * wired_srvboot_accept and driven together thereafter (wired_srvloop_step
 * takes the same pair). */
typedef struct {
  wired_server*  s; /**< server-side handshake orchestrator */
  wired_srvloop* l; /**< HTTP/3 wire loop driven after the bootstrap */
} wired_srvboot_conn;

/** The fixed server identity to boot with and the client's Initial datagram to
 * recover the ClientHello from. */
typedef struct {
  const wired_srvboot_id* id;    /**< fixed server identity to boot with */
  wired_mspan             dgram; /**< the client's Initial datagram */
} wired_srvboot_in;

/** Most Handshake flight datagrams a bootstrap seals: sized past
 * quic-interop-runner's deliberately inflated 9-cert amplificationlimit
 * chain (~10KB TLS flight, ~10 chunks at the per-datagram CRYPTO chunk
 * size) with headroom. */
#define WIRED_SRVBOOT_FLIGHT_MAX 12

/** The sealed reply datagrams of a bootstrap. The Initial is kept separate
 * because it alone is padded to 1200 bytes (RFC 9000 14.1); a TLS flight too
 * large for one MTU datagram is split into several Handshake packets
 * (RFC 9000 19.6), concatenated in flight and sliced by dgram_len. The caller
 * sends the Initial first, then each flight slice as its own UDP datagram. */
typedef struct {
  wired_obuf* initial; /**< sealed server Initial datagram (>= 1200 bytes) */
  wired_obuf* flight;  /**< all sealed Handshake datagrams, concatenated */
  usz dgram_len[WIRED_SRVBOOT_FLIGHT_MAX]; /**< each flight datagram's length */
  usz dgram_count; /**< flight datagrams sealed (their lengths sum to
                      flight->len) */
  u64 client_pn;   /**< the client Initial's recovered packet number (the one
                      the server Initial acknowledges, RFC 9000 13.2.1) */
} wired_srvboot_out;

/** Recover the ClientHello from the protected Initial datagram, initialize the
 * server and its HTTP/3 loop with in->id, build the server flight, and seal
 * it: a server Initial (ServerHello, acknowledging the client Initial) into
 * out->initial, and the Handshake flight (Certificate/CertificateVerify/
 * Finished) into out->flight as one Handshake packet datagram per CRYPTO
 * chunk (RFC 9000 19.6), recording each datagram's length in out->dgram_len
 * and the count in out->dgram_count. Sets both obufs' len.
 * The caller registers its request handler on conn->l via
 * wired_srvloop_set_handler.
 * @param conn the orchestrator/loop pair to cold-start
 * @param in the fixed server identity and the client's Initial datagram
 * @param out receives the sealed server Initial and Handshake datagrams
 * @return 1 on success, 0 if the datagram is not a valid Initial, the
 *   open/reassembly fails, or the flight cannot be built or does not fit. */
int wired_srvboot_accept(
    const wired_srvboot_conn* conn,
    const wired_srvboot_in*   in,
    wired_srvboot_out*        out);

/** Largest Version Negotiation packet wired_srvboot_vneg writes: byte0,
 * Version, two 255-byte connection ids with their length bytes (RFC 8999
 * 5.1) and up to 16 supported versions (VERS_MAX). */
#define WIRED_SRVBOOT_VN_MAX (1 + 4 + 2 * (1 + 255) + 4 * 16)

/** Answer a long-header datagram of an unsupported version with a Version
 * Negotiation packet offering the versions this server accepts -- v2 then
 * v1 (RFC 9368 5), narrowed by `versions` -- with connection ids swapped
 * (RFC 9000 5.2.2 / RFC 8999 6). The connection ids of an unsupported
 * version may be up to 255 bytes long (RFC 8999 5.1) and are echoed as
 * received. No response for: a datagram under 1200 bytes (amplification
 * guard, RFC 9000 6), version 0 (never answer a Version Negotiation packet
 * with another, RFC 9000 6.1), an accepted version, a short header, or a
 * truncated header.
 * @param dg the received datagram
 * @param versions WIRED_VERSIONS_* bits the server accepts (0 = all)
 * @param out receives the Version Negotiation packet
 * @param cap bytes available at out (WIRED_SRVBOOT_VN_MAX always fits)
 * @return bytes written, or 0 when no response is owed. */
usz wired_srvboot_vneg(wired_span dg, u32 versions, u8* out, usz cap);

/** Datagrams a boot's accumulator holds verbatim while waiting for 0-RTT keys
 * (wired_srvboot_acc.zerortt_dg): comfortably past a real quic-go 0-RTT
 * burst (26 single-packet datagrams observed live). */
#define WIRED_SRVBOOT_ZERORTT_MAX 32
/** Byte capacity of one buffered 0-RTT datagram: past RFC 9000 14.1's
 * 1200-byte Initial floor and a real Ethernet MTU's ~1500-byte payload, the
 * range every 0-RTT datagram observed live falls within. */
#define WIRED_SRVBOOT_ZERORTT_DG_MAX 1500

/** One nascent connection's ClientHello reassembly across Initial datagrams:
 * a ClientHello too big for one Initial (a post-quantum hybrid key share
 * pushes it near 1.7KB) arrives as CRYPTO chunks spread over several packets
 * (RFC 9000 19.6), and the server may not build its flight until the whole
 * message is contiguous. The reassembly's backing memory (cr_mem) lives
 * here and is passed to each crecv_* call; cr holds no pointer. */
typedef struct {
  crecv cr; /**< CRYPTO stream reassembly state over cr_mem */
  /** cr's backing memory: the ClientHello stream (RFC 9000 7.5 minimum). */
  u8           cr_mem[2 * CRECV_INITIAL_BUF];
  wired_header hdr; /**< the first datagram's header: its DCID is the ODCID
                       the Initial keys derive from (fixed for the whole
                       boot), its SCID the id the server replies to */
  u64 largest_pn;   /**< highest Initial packet number opened so far (the one
                       the boot flight acknowledges, RFC 9000 13.2.1) */
  int any;          /**< 1 once the first datagram bound this accumulator */
  usz opened;       /**< Initial packets successfully opened so far — 0 means
                       nothing authenticated yet and the attempt is
                       abandonable without loss */
  /** Send counter of the server's Initial packet-number space (RFC 9000
   * 12.3): the next unused pn. Partial-ClientHello ACKs
   * (wired_srvboot_partial_ack) take it directly; the HelloRetryRequest,
   * the accept flight and a refusal take it through
   * wired_srvboot_flight_pn. Starts at 2: pn 1 is reserved for an accept
   * flight or refusal sent before anything else moved the space. */
  u64 ack_pn;
  /** RFC 9846 4.2.4: crypto-stream offset the retried ClientHello2 starts
   * at (= ClientHello1's full length), recorded when the HelloRetryRequest
   * went out; 0 while no HRR was sent. Doubles as the "HRR sent" flag: the
   * accumulator keeps ClientHello1's bytes (the crypto stream continues)
   * and completeness/extraction switch to the message at this offset. */
  usz hrr_off;
  /** RFC 9000 19.6: the server->client Initial crypto stream's next send
   * offset -- the HelloRetryRequest's own length once one went out (the
   * post-retry ServerHello continues the same stream, it must not restart
   * at offset 0), 0 otherwise. */
  usz ini_tx_off;
  /** RFC 9368 2.3 / RFC 9369 4.1: the version a sealed HelloRetryRequest
   * or accept flight went out in -- the negotiated version the client has
   * been shown, so every later server Initial of this boot uses it too.
   * 0 while neither was sent: Initials then carry hdr.version. */
  u32 switched_version;
  /** RFC 9000 13.4.1: cumulative ECN counts of the datagrams this boot has
   * physically received (wired_srvboot_acc_ecn_note), carried on the accept
   * flight's / HRR's / partial acks' Initial ACK -- the peer validates ECN
   * against the FIRST acknowledgment of a packet it ECT-marked, so waiting
   * for the 1-RTT ACK is already too late (ngtcp2 declares the path not
   * capable and stops marking). */
  u64 ecn_ect0;
  /** Cumulative count of ECT(1)-marked datagrams (see ecn_ect0). */
  u64 ecn_ect1;
  /** Cumulative count of CE-marked datagrams (see ecn_ect0). */
  u64 ecn_ce;
  /** An additional DCID admitted alongside the bound one
   * (wired_srvboot_acc_allow): the server's own scid, which the client
   * switches to after the first server packet (RFC 9000 7.2). The Initial
   * keys stay the bound ODCID's either way (RFC 9001 5.2). */
  u8 alt_dcid[WIRED_MAX_CID_LEN];
  /** Length of alt_dcid; 0 while none is allowed. */
  u8 alt_dcid_len;
  /** RFC 10069 4: 1 once an Initial of this attempt was read only up to a
   * frame of the multipath extension, which an Initial must not hold. */
  u8 mp_cut;
  /** RFC 9001 4.6.1: 0-RTT datagrams arrive interleaved with the Initials
   * this accumulator is reassembling the ClientHello from, but their own
   * packet-protection keys (sdrv_early_keys) do not exist until the
   * ClientHello is complete and the server has accepted the PSK -- so each
   * whole raw 0-RTT datagram is held here verbatim and only opened once
   * wired_srvboot_accept_acc succeeds (RFC 9000 12.2: never split a
   * datagram's own coalesced packets apart, replay each one exactly as
   * received). A datagram beyond WIRED_SRVBOOT_ZERORTT_MAX is simply dropped
   * (its stream data is resent by the client's own retransmission once
   * 0-RTT keys never confirm it, or is covered once the client re-sends
   * over 1-RTT). */
  u8 zerortt_dg[WIRED_SRVBOOT_ZERORTT_MAX][WIRED_SRVBOOT_ZERORTT_DG_MAX];
  /** Byte length of each held 0-RTT datagram in zerortt_dg. */
  usz zerortt_len[WIRED_SRVBOOT_ZERORTT_MAX];
  /** Arrival clock (ms) of each held datagram in zerortt_dg, so the
   * replay reports the wait in its ACK Delay (RFC 9000 13.2.5). */
  u64 zerortt_ms[WIRED_SRVBOOT_ZERORTT_MAX];
  /** Number of 0-RTT datagrams currently held. */
  usz zerortt_n;
  /** Arrival clock (ms) of the datagram being fed, set by the caller
   * before each feed/hold; a held copy records it in zerortt_ms.
   * wired_srvboot_acc_reset keeps it: srvrun_serve_slot stamps it before
   * srvrun_boot_feed resets the accumulator. */
  u64 rx_ms;
} wired_srvboot_acc;

/** Empty the accumulator for a fresh connection attempt.
 * @param a the accumulator to reset */
void wired_srvboot_acc_reset(wired_srvboot_acc* a);

/** The accept flight's server Initial packet number: 1, or the next unused
 * pn from the partial-ack counter once a HelloRetryRequest or a
 * partial-ClientHello ACK already advanced the Initial pn space past 1
 * (sending pn 1 after them would move the space backwards and the peer
 * would discard the flight as too old). Consumes the counter. */
u64 wired_srvboot_flight_pn(wired_srvboot_acc* a);

/** Absorb one Initial datagram: every coalesced Initial packet in it is
 * opened with the bound ODCID's keys and its CRYPTO chunks land at their
 * stream offsets (duplicates and any arrival order are fine). The first
 * datagram binds the accumulator; later ones must repeat its DCID. RFC 9001
 * 4.6.1: a datagram whose leading packet is 0-RTT instead (no Initial keys
 * exist to open it with yet) is held verbatim in a's zerortt_dg buffer
 * rather than refused, for wired_srvboot_acc_zerortt_take to open once
 * wired_srvboot_accept_acc succeeds.
 * @param a the accumulator
 * @param dg the received datagram (opened in place)
 * @return 1 if at least one Initial packet in the datagram authenticated
 *   and was absorbed, or the datagram was buffered as 0-RTT; 0 if it was
 *   refused outright (unparseable, a foreign DCID, or nothing in it opened
 *   under the bound keys). */
int wired_srvboot_acc_feed(wired_srvboot_acc* a, wired_mspan dg);

/** RFC 9000 13.4.1: count one received datagram's ECN codepoint (RFC 3168:
 * 0 Not-ECT, 1 ECT(1), 2 ECT(0), 3 CE) toward the Initial ACK's cumulative
 * totals. Call once per physically received datagram while the boot is in
 * progress, alongside the loop-level wired_srvloop_ecn_note.
 * @param a the accumulator
 * @param ecn the datagram's ECN codepoint */
void wired_srvboot_acc_ecn_note(wired_srvboot_acc* a, u8 ecn);

/** RFC 9001 4.6.1 / 5.7: buffer dg verbatim for later replay -- a 0-RTT
 * datagram arriving before this boot's keys exist, or a 1-RTT datagram
 * arriving before the client Finished is verified (processing it early is
 * forbidden; dropping it un-ACKed loses the request when the client never
 * retransmits the stream). Silently dropped when the buffer is full.
 * @param a the accumulator
 * @param dg the datagram, copied into a's own storage */
void wired_srvboot_acc_hold(wired_srvboot_acc* a, wired_mspan dg);

/** @param a the accumulator
 * @return the number of whole datagrams held in a
 *   (wired_srvboot_acc_zerortt_take indexes 0..this). */
usz wired_srvboot_acc_zerortt_count(const wired_srvboot_acc* a);

/** The i'th buffered 0-RTT datagram, verbatim as received.
 * @param a the accumulator
 * @param i index, 0 <= i < wired_srvboot_acc_zerortt_count(a)
 * @return the datagram's bytes as a view into a's own storage. */
wired_span wired_srvboot_acc_zerortt_take(const wired_srvboot_acc* a, usz i);

/** Admit dcid alongside the bound one: after the server's first packet the
 * client switches its DCID to the server's scid (RFC 9000 7.2), and its
 * remaining ClientHello pieces arrive under that new DCID. Keys stay the
 * bound ODCID's (RFC 9001 5.2).
 * @param a the accumulator
 * @param dcid the additional DCID to admit (the server's own scid) */
void wired_srvboot_acc_allow(wired_srvboot_acc* a, wired_span dcid);

/** Seal an ACK-only server Initial acknowledging the highest Initial opened
 * so far (RFC 9000 13.2.1) — sent while the ClientHello is still
 * incomplete, so a client whose missing piece keeps getting dropped still
 * hears the server is alive instead of timing out. No-op before anything
 * authenticated (nothing may be reflected to an unproven address,
 * RFC 9000 8.1).
 * @param a the accumulator (its ack_pn advances on success)
 * @param scid the server's own connection id for the header
 * @param out receives the sealed datagram
 * @param cap bytes available at out
 * @return bytes written, or 0 when nothing was opened yet or sealing
 *   failed. */
usz wired_srvboot_partial_ack(
    wired_srvboot_acc* a, wired_span scid, u8* out, usz cap);

/** RFC 9846 4.2.4 / RFC 9000 19.6: ClientHello2 continues the crypto stream
 * where ClientHello1 ended, so any CRYPTO byte placed past that offset
 * after the HelloRetryRequest went out is ClientHello2's -- in order or
 * not. Bytes placed there earlier were dropped when the HRR was armed.
 * @param a the accumulator
 * @return 1 once a HelloRetryRequest went out and a ClientHello2 byte was
 *   buffered. */
int wired_srvboot_acc_ch2_begun(const wired_srvboot_acc* a);

/** @param a the accumulator
 * @return 1 once the buffered CRYPTO prefix folds a complete ClientHello. */
int wired_srvboot_acc_complete(const wired_srvboot_acc* a);

/** RFC 9001 4.1.3: a client sends only its ClientHello at the Initial
 * level, so Initial CRYPTO bytes past it would stay unconsumed once the
 * connection moves on to Handshake keys -- a PROTOCOL_VIOLATION.
 * @param a the accumulator
 * @return 1 if a is complete and its contiguous CRYPTO prefix runs past the
 *   ClientHello. */
int wired_srvboot_acc_trailing(const wired_srvboot_acc* a);

/** wired_srvboot_accept_acc return: a HelloRetryRequest went out instead of
 * the accept flight (RFC 9846 4.2.4 -- the ClientHello offered no x25519
 * key_share). out->initial holds the sealed HRR Initial; the accumulator
 * must be kept intact (the retried ClientHello2 continues the same crypto
 * stream) and wired_srvboot_accept_acc called again once it is complete. */
#define WIRED_SRVBOOT_HRR 2

/** Cold-start the connection from a completed accumulator: initialize the
 * server and loop from the bound header, fold the reassembled ClientHello,
 * and seal the flight, acknowledging the highest Initial packet number
 * received (out fields as in wired_srvboot_accept).
 * @param conn the orchestrator/loop pair to cold-start
 * @param id the fixed server identity
 * @param a a complete accumulator (wired_srvboot_acc_complete)
 * @param out receives the sealed flight and the acknowledged packet number
 * @return 1, WIRED_SRVBOOT_HRR when a HelloRetryRequest was sealed instead
 *   (see its doc), or 0 when the accumulator is incomplete or the boot
 *   fails. */
int wired_srvboot_accept_acc(
    const wired_srvboot_conn* conn,
    const wired_srvboot_id*   id,
    wired_srvboot_acc*        a,
    wired_srvboot_out*        out);

/** Refuse an authenticated but unservable connection attempt: an Initial
 * CONNECTION_CLOSE acknowledging the highest received packet number so the
 * peer stops retransmitting and fails fast (RFC 9000 10.2). It takes its
 * packet number by the accept flight's rule (wired_srvboot_flight_pn), so
 * it never reuses one a HelloRetryRequest or a partial-ClientHello ACK
 * already spent (RFC 9000 12.3).
 * A refusal is terminal for the accumulator: it is not reusable until
 * wired_srvboot_acc_reset.
 * @param a the bound accumulator of the refused attempt (its ack_pn
 *   advances when the Initial pn space has already moved past pn 1)
 * @param scid the server connection id to answer with
 * @param error_code RFC 9001 8.2 CRYPTO_ERROR (0x0100 | TLS alert) to report,
 *   e.g. sdrv_last_error's value -- 0 falls back to the generic TLS
 *   handshake_failure code (0x128, RFC 9001 4.8) when the caller has no more
 *   specific cause on hand.
 * @param out receives the sealed Initial datagram
 * @param cap bytes available at out
 * @return bytes written, or 0 on overflow. */
usz wired_srvboot_refusal(
    wired_srvboot_acc* a, wired_span scid, u64 error_code, u8* out, usz cap);

#endif
