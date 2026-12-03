#ifndef APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_BOOT_H
#define APP_HTTP3_SERVER_SRVRUN_SRVRUN_IMPL_BOOT_H

/* Internal to srvrun: the boot-flight replay limits, split out of
 * srvrun_impl_srvrun.h for the Halstead file cap. */

/* RFC 9000 21.6 (Slowloris): a boot must confirm, or open a client
 * Handshake packet, within this many ms of claiming its slot, whatever its
 * last fragment's age -- the idle sweep alone lets a peer hold a
 * pre-handshake slot forever by trickling one Initial fragment (or Initial
 * retransmit) just inside WIRED_SRVRUN_IDLE_MS (30 s). 10 s clears even a
 * 2 s-RTT path through a HelloRetryRequest round trip plus a two-round
 * antiamp-gated flight, and stays under the idle timeout so the sweep's
 * existing cadence reaps it. A boot that opened a client Handshake packet
 * has proven its keys and address (RFC 9000 8.1) and is left to the idle
 * timeout, so a lost client Finished can still be retransmitted. */
#define SRVRUN_BOOT_DEADLINE_MS 10000

/* Boot flight replays cap their probe spacing here instead of letting the
 * RFC 9002 6.2 doubling run free: an unconfirmed handshake is a mutual-
 * backoff trap -- the client's own loss timers inflate under the same
 * losses, and once both sides wait out multi-second timers a 30%-loss
 * handshake takes tens of seconds. The boot RTT seed is one arrival
 * sample and can only overestimate (a loss-delayed sample reads ~1-2s on
 * a 30ms path), so an uncapped or softly-capped deadline lands every
 * replay behind the peer's own ~1s handshake timer -- the peer's probe
 * always fires first and its timers keep inflating (observed live:
 * quiche's post-download close then waits 3xPTO, and with an inflated PTO
 * single connections idled 30-50s). 300ms tracks what a correctly
 * measured ~30-60ms RTT PTO would probe at; a fully blocked replay
 * consumes no probe budget, so on slow or quiet paths the antiamp gate --
 * not this cap -- sets the real pace. The replay is boot-only and bounded:
 * antiamp (<= 3x client bytes) until a client Handshake packet validates
 * the address (RFC 9000 8.1), then SRVRUN_BOOT_PTO_MAX rounds without an
 * acknowledgment, each triggered by this timer or a processed client
 * Handshake packet (srvrun_hs_probe_pending), never by an unopened one;
 * congestion backoff for real data still applies post-confirm via
 * srvrun_pto_slot's uncapped deadline. */
#define SRVRUN_BOOT_RESEND_CAP_MS 300

/* Boot-stage probe budget: sized so the capped cadence still outlives a
 * peer's default 30s idle window (RFC 9000 10.1) before the slot is
 * reclaimed -- 120 fires x <=300ms spans ~36s. Fully antiamp-blocked fires
 * do not consume this budget (srvrun_resend_boot_flight's 0 return), so a
 * silent unbudgeted peer is bounded by the idle sweep, not this count. */
#define SRVRUN_BOOT_PTO_MAX 120

/* The boot packet number spaces, indexing srvrun_conn.boot_sent_ms. */
#define SRVRUN_BOOT_SP_INI 0
#define SRVRUN_BOOT_SP_HS 1

/* RFC 9002 6.2.4: "An endpoint MAY send up to two full-sized datagrams
 * containing ack-eliciting packets" on one PTO expiration. */
#define SRVRUN_BOOT_PROBE_DGRAMS 2

#endif
