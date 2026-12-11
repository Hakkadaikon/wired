#ifndef APP_HTTPS_CLIENT_HTTPS_H
#define APP_HTTPS_CLIENT_HTTPS_H

/** @file
 * Outbound HTTPS GET client: caller-owned storage, non-blocking, polled.
 * One request resolves the host (A, then AAAA only when there is no A),
 * checks the first address against the SSRF policy, connects over TCP,
 * runs TLS 1.3 (SNI = host) and reads one HTTP/1.1 response into a
 * caller buffer. Each wired_https_step makes one non-blocking attempt. */

#include "app/dns/dnsstub/dnsstub.h"
#include "app/http1/h1/h1resp.h"
#include "app/https/ssrf/ssrf.h"
#include "common/bytes/span/span.h"
#include "common/platform/sys/syscall.h"
#include "crypto/pki/trust/castore/castore.h"
#include "tls/handshake/roles/tcpclient/tlsc.h"
#include "transport/io/socket/io/udp.h"

/** wired_https_step result: the request is still running. */
#define WIRED_HTTPS_PENDING 0
/** wired_https_step result: a 2xx response is in status and body (a
 * caller that needs one exact status, like NIP-05's 200, checks it). */
#define WIRED_HTTPS_DONE 1
/** wired_https_step result: failed; err says where. */
#define WIRED_HTTPS_ERR (-1)

/** Longest request path (query included) wired_https_get accepts:
 * "/.well-known/nostr.json?name=" (29) plus a NIP-05 local part fits
 * with room to spare. */
#define WIRED_HTTPS_PATH_MAX 512

/** Everything one request sends (the buffer only grows): ClientHello
 * (<= ~420 with a 253-byte SNI), client Certificate (30), Finished (58),
 * the request record (<= 854 + 22) and close_notify or one alert (24) are
 * 1408. The remaining 640 bytes hold the KeyUpdate answers one request
 * can make (at least 23 x 27; a shorter flight leaves room for more);
 * the request for one that no longer fits fails the request. */
#define WIRED_HTTPS_TX_CAP 2048

/** Trust bundle PEM capacity: the host bundle measured 2026-11-30
 * (/etc/ssl/certs/ca-certificates.crt, 180744 B, 120 roots) with ~40%
 * headroom. */
#define WIRED_HTTPS_TRUST_PEM_MAX (256u * 1024u)
/** Trust bundle DER capacity: base64 decodes 4 bytes to at most 3, so 3/4
 * of the PEM capacity always fits (measured DER total 128549 B). */
#define WIRED_HTTPS_TRUST_DER_MAX (192u * 1024u)
/** Trust anchor slots: 120 roots measured, ~2x headroom. */
#define WIRED_HTTPS_TRUST_ROOTS 256

/** Why a request failed (for logs; every one means "fail"). */
typedef enum {
  WIRED_HTTPS_E_NONE,      /**< no error (or aborted) */
  WIRED_HTTPS_E_DNS,       /**< no address, or the resolver failed */
  WIRED_HTTPS_E_CONNECT,   /**< TCP connect, send or receive failed */
  WIRED_HTTPS_E_TLS,       /**< TLS handshake or record failure */
  WIRED_HTTPS_E_CERT,      /**< chain, host name or CertificateVerify */
  WIRED_HTTPS_E_POLICY,    /**< URL, pin or resolved address refused */
  WIRED_HTTPS_E_HTTP,      /**< malformed or unsupported response */
  WIRED_HTTPS_E_TOO_LARGE, /**< the body filled opt.body and failed */
  WIRED_HTTPS_E_TIMEOUT,   /**< the deadline passed */
  WIRED_HTTPS_E_STATUS,    /**< a status other than 2xx (3xx included) */
} wired_https_err;

/** Request options, read by wired_https_get only.
 * views: trust=caller, body=caller */
typedef struct {
  const castore* trust; /**< trust anchors (wired_https_load_trust) */
  dnsstub_ns     ns;    /**< name server (wired_dnsstub_resolvconf_first_ns) */
  u32            timeout_ms; /**< whole-request deadline from now_ms */
  wired_mspan    body;       /**< response body buffer; n is the cap */
  /** End-to-end tests only: with pin_port set, the request connects to
   * pin_ip:pin_port instead of the SSRF-checked address, and only when
   * DNS returned exactly pin_ip; pin_ip must be in 127/8. */
  u8  pin_ip[4];
  u16 pin_port; /**< 0: no pin (production) */
} wired_https_opt;

/** One request, about 140 KiB: keep it in static or slot storage, never on
 * the stack, and zero it before first use (static storage is): a zeroed
 * request is idle. status, err and body are the results; the rest is
 * internal.
 * views: body=caller, trust=caller */
typedef struct {
  int            res;       /**< WIRED_HTTPS_PENDING / _DONE / _ERR */
  u8             err;       /**< wired_https_err */
  u8             stage;     /**< internal: the next stage handler */
  u16            status;    /**< HTTP status code, once a response is parsed */
  wired_span     body;      /**< on DONE: the body, a view into opt.body */
  const castore* trust;     /**< internal: opt.trust */
  dnsstub_ns     ns;        /**< internal: opt.ns */
  u8             pin_ip[4]; /**< internal: opt.pin_ip */
  u16            pin_port;  /**< internal: opt.pin_port */
  u64            deadline_ms;                /**< internal */
  i64            fd;                         /**< internal: TCP socket */
  sockaddr       sa;                         /**< internal: the target */
  usz            host_n;                     /**< internal */
  usz            path_n;                     /**< internal */
  usz            tx_off;                     /**< internal: tx sent */
  usz            tx_n;                       /**< internal: tx queued */
  u8             host[SSRF_HOST_MAX];        /**< internal: copied host */
  u8             path[WIRED_HTTPS_PATH_MAX]; /**< internal: copied path */
  u8             tx[WIRED_HTTPS_TX_CAP];     /**< internal: unsent bytes */
  u8             app[TLSC_RX_CAP];           /**< internal: decrypted data */
  dnsstub        dns;                        /**< internal */
  h1resp         resp;                       /**< internal */
  tlsc           tls;                        /**< internal */
} wired_https_req;

/** Start a GET of url ("https://" host [path], see ssrf_url_ok): copies
 * host and path into r (no view of url is kept) and sends the A query.
 * No I/O happens when the URL, the path length or the pin is refused. A
 * request still running in r is aborted first.
 * @param r     request storage (zeroed or used before; overwritten)
 * @param o     options (read now, not kept; trust and body stay borrowed)
 * @param url   the URL
 * @param now_ms monotonic milliseconds; the deadline is now_ms + timeout
 * @return 1 when started, 0 when it failed at once (r->err says why) */
int wired_https_get(
    wired_https_req* r, const wired_https_opt* o, wired_span url, u64 now_ms);

/** One non-blocking attempt at the current stage.
 * @param r      a request started by wired_https_get
 * @param now_ms monotonic milliseconds
 * @return WIRED_HTTPS_PENDING, WIRED_HTTPS_DONE or WIRED_HTTPS_ERR; once
 *   final it stays there. On DONE or ERR every socket is closed and the
 *   TLS state wiped. An idle (zeroed) request returns WIRED_HTTPS_ERR and
 *   touches nothing. */
int wired_https_step(wired_https_req* r, u64 now_ms);

/** Close the sockets of a running request and wipe r; it then reports
 * WIRED_HTTPS_ERR with err WIRED_HTTPS_E_NONE. An idle or finished
 * request is left as it is (its sockets are already closed).
 * @param r the request */
void wired_https_abort(wired_https_req* r);

/** Load a PEM trust bundle (e.g. /etc/ssl/certs/ca-certificates.crt):
 * every CERTIFICATE block is decoded into der and offered to castore_add;
 * one castore_add refuses (malformed, or the store is full) is counted in
 * *skipped, blocks with another label are ignored. A block that does not
 * decode (bad base64, no END line) stops the walk: the roots after it are
 * not loaded (fail closed). store's entries are views into der, which
 * must outlive store.
 * @param path    NUL-terminated file path
 * @param pem     buffer for the file text (WIRED_HTTPS_TRUST_PEM_MAX)
 * @param der     buffer for the decoded roots, at least 3/4 of pem.n
 *   (WIRED_HTTPS_TRUST_DER_MAX)
 * @param store   an initialized castore (WIRED_HTTPS_TRUST_ROOTS entries)
 * @param skipped receives the number of certificates not stored
 * @return the number of roots in store, 0 when the file is unreadable or
 *   larger than pem, der is too small, or no root was accepted */
usz wired_https_load_trust(
    const char* path,
    wired_mspan pem,
    wired_mspan der,
    castore*    store,
    usz*        skipped);

#endif
