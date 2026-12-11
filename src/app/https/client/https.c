#include "app/https/client/https.h"

#include "app/https/client/https_impl.h"
#include "app/https/ssrf/ssrf.h"
#include "common/bytes/util/bytes.h"
#include "transport/io/socket/tcp/tcpc.h"

/* RFC 9110 15.3 */
int https_status_ok(u16 status) { return status >= 200 && status <= 299; }

/* RFC 9846 6.1, 6.2: close_notify (written only by an open connection:
 * the DNS and connect stages, an abort and an answered close_notify add
 * nothing) or the alert tlsc_take queued, before the socket closes. Needs
 * the write key, so before the TLS state is wiped.
 * shortcut: one non-blocking send; a socket that would block loses the
 * alert (RFC 9846 6.2 SHOULD), and closing with received data still
 * unread makes Linux send RST instead of FIN, so the peer may drop the
 * alert it has not read yet (a too-large response, an HTTP parse error,
 * a bad status, a certificate error in mid-flight). Upgrade to a
 * draining close state if a peer is seen to depend on it. */
static void https_bye(wired_https_req* r) {
  wired_obuf tx = https_tx_room(r);
  if (r->fd < 0) {
    return;
  }
  r->tx_n += tlsc_close(&r->tls, &tx);
  https_flush(r);
}

int https_end(wired_https_req* r, int res, u8 err) {
  dnsstub_close(&r->dns);
  https_bye(r);
  tcpc_close(r->fd);
  r->fd = -1;
  bytes_wipe(&r->tls, sizeof(r->tls));
  r->res   = res;
  r->err   = err;
  r->stage = HTTPS_ST_END;
  return res;
}

int https_fail(wired_https_req* r, u8 err) {
  return https_end(r, WIRED_HTTPS_ERR, err);
}

int https_dns_begin(wired_https_req* r, u16 qtype, u8 stage) {
  wired_span host = wired_span_of(r->host, r->host_n);
  if (!dnsstub_start(&r->dns, &r->ns, host, qtype, r->deadline_ms)) {
    return https_fail(r, WIRED_HTTPS_E_DNS);
  }
  r->stage = stage;
  return WIRED_HTTPS_PENDING;
}

/* D7: the e2e pin is the one SSRF exception, so it may only point at
 * IPv4 loopback. */
static int https_pin_valid(const wired_https_opt* o) {
  return o->pin_port == 0 || o->pin_ip[0] == 127;
}

static int https_url_ok(
    const wired_https_opt* o, wired_span url, wired_span* h, wired_span* p) {
  return ssrf_url_ok(url, h, p) && p->n <= WIRED_HTTPS_PATH_MAX &&
         https_pin_valid(o);
}

static void https_reset(
    wired_https_req* r, const wired_https_opt* o, u64 now_ms) {
  bytes_memset(r, 0, sizeof(*r));
  r->fd     = -1;
  r->dns.fd = -1;
  r->trust  = o->trust;
  r->ns     = o->ns;
  bytes_memcpy(r->pin_ip, o->pin_ip, 4);
  r->pin_port    = o->pin_port;
  r->deadline_ms = now_ms + o->timeout_ms;
  h1resp_init(&r->resp, o->body);
}

int wired_https_get(
    wired_https_req* r, const wired_https_opt* o, wired_span url, u64 now_ms) {
  wired_span h = {0, 0}, p = {0, 0};
  wired_https_abort(r); /* a request still running would leak its fds */
  https_reset(r, o, now_ms);
  if (!https_url_ok(o, url, &h, &p)) {
    https_fail(r, WIRED_HTTPS_E_POLICY);
    return 0;
  }
  r->host_n = h.n;
  r->path_n = p.n;
  bytes_memcpy(r->host, h.p, h.n);
  bytes_memcpy(r->path, p.p, p.n);
  return https_dns_begin(r, DNSMSG_TYPE_A, HTTPS_ST_DNS_A) ==
         WIRED_HTTPS_PENDING;
}

/* IDLE (zeroed: fd 0 is not ours) and END own no socket. */
static int https_live(const wired_https_req* r) {
  return r->stage > HTTPS_ST_IDLE && r->stage < HTTPS_ST_END;
}

static int https_final(const wired_https_req* r) {
  return r->stage == HTTPS_ST_END ? r->res : WIRED_HTTPS_ERR;
}

int wired_https_step(wired_https_req* r, u64 now_ms) {
  if (!https_live(r)) {
    return https_final(r);
  }
  if (now_ms >= r->deadline_ms) {
    return https_fail(r, WIRED_HTTPS_E_TIMEOUT);
  }
  return https_stages[r->stage](r, now_ms);
}

void wired_https_abort(wired_https_req* r) {
  if (!https_live(r)) {
    return;
  }
  https_end(r, WIRED_HTTPS_ERR, WIRED_HTTPS_E_NONE);
  bytes_wipe(r, sizeof(*r));
  r->fd     = -1;
  r->dns.fd = -1;
  r->res    = WIRED_HTTPS_ERR;
  r->stage  = HTTPS_ST_END;
}
