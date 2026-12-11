#ifndef APP_HTTPS_CLIENT_HTTPS_IMPL_H
#define APP_HTTPS_CLIENT_HTTPS_IMPL_H

/* Internal to src/app/https/client: the stage numbers (wired_https_req
 * stage) and the pieces shared between https.c, https_stage.c and
 * https_io.c. */

#include "app/https/client/https.h"

/* D2: IDLE (a zeroed request) -> DNS_A -> DNS_AAAA (only when A found no
 * address) -> CONNECT -> TLS -> HTTP (send the request, read the
 * response) -> END. Live: strictly between IDLE and END. */
#define HTTPS_ST_IDLE 0
#define HTTPS_ST_DNS_A 1
#define HTTPS_ST_DNS_AAAA 2
#define HTTPS_ST_CONNECT 3
#define HTTPS_ST_TLS 4
#define HTTPS_ST_HTTP 5
#define HTTPS_ST_END 6

/* Send whatever is queued plus close_notify, or the pending alert (one
 * attempt), close every socket, wipe the TLS state and make res final.
 * Returns res. */
int https_end(wired_https_req* r, int res, u8 err);

/* https_end(r, WIRED_HTTPS_ERR, err) */
int https_fail(wired_https_req* r, u8 err);

/* Send the qtype query; stage on success, else E_DNS. Returns the step
 * result. */
int https_dns_begin(wired_https_req* r, u16 qtype, u8 stage);

/* Where the next outgoing bytes go (tx only grows). */
wired_obuf https_tx_room(wired_https_req* r);

/* One send attempt of the queued bytes; a partial send leaves the rest
 * queued. A send error is left to the receive that follows: a reset or
 * closed socket reads as an error or EOF there. */
void https_flush(wired_https_req* r);

/* CONNECT -> TLS: start tlsc (clock_ymdhms() for validity) and queue the
 * ClientHello. Returns the step result. */
int https_tls_begin(wired_https_req* r);

/* After a tlsc start into tx (from https_tx_room): ok queues tx and moves
 * to TLS, else E_TLS. Returns the step result. Also the test seam: a
 * test starts tlsc itself (tlsc_start_seeded, a fixed now) and calls
 * this. */
int https_tls_started(wired_https_req* r, int ok, const wired_obuf* tx);

/* The TLS and HTTP stages: one send attempt of the queued bytes, then one
 * receive through tlsc into h1resp. */
int https_st_io(wired_https_req* r, u64 now_ms);

/* RFC 9110 15.3: 200..299 */
int https_status_ok(u16 status);

/* h1resp is DONE: record the status; 2xx ends DONE with the body view,
 * anything else E_STATUS. Returns the step result. */
int https_done(wired_https_req* r, int st);

/* Stage handlers, indexed by HTTPS_ST_* (IDLE and END are never run). */
extern int (*const https_stages[HTTPS_ST_END])(wired_https_req* r, u64 now);

#endif
