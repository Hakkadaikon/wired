#include "app/https/client/https_impl.h"
#include "app/https/ssrf/ssrf.h"
#include "common/bytes/util/bytes.h"
#include "transport/io/socket/tcp/tcpc.h"

#define HTTPS_PORT 443

/* ---- DNS -> CONNECT ---- */

static u16 https_port(const wired_https_req* r) {
  return r->pin_port ? r->pin_port : HTTPS_PORT;
}

/* r->sa as connect() will get it; the family follows the answer length. */
static u16 https_target(wired_https_req* r, const u8* a, usz n) {
  static const u8 any[4] = {0};
  int             v6     = n == 16;
  wired_udp_addr(&r->sa, https_port(r), v6 ? any : a);
  bytes_memcpy(r->sa.addr, a, 16u * (usz)v6);
  return v6 ? WIRED_AF_INET6 : WIRED_AF_INET;
}

/* D7: a pinned request goes only where DNS said exactly pin_ip. */
static int https_pinned(const wired_https_req* r, u16 family) {
  return family == WIRED_AF_INET &&
         bytes_span_eq(
             wired_span_of(r->sa.addr + 12, 4), wired_span_of(r->pin_ip, 4));
}

/* Checked on the sockaddr handed to connect(), so a rebinding answer
 * cannot slip past. */
static int https_allowed(const wired_https_req* r, u16 family) {
  return r->pin_port ? https_pinned(r, family) : ssrf_addr_ok(&r->sa, family);
}

/* D7: the first address only; a forbidden one fails, no fallback. */
static int https_connect(wired_https_req* r, const u8* a, usz n) {
  u16 family = https_target(r, a, n);
  if (!https_allowed(r, family)) {
    return https_fail(r, WIRED_HTTPS_E_POLICY);
  }
  r->fd = tcpc_open(&r->sa, family);
  if (r->fd < 0) {
    return https_fail(r, WIRED_HTTPS_E_CONNECT);
  }
  r->stage = HTTPS_ST_CONNECT;
  return WIRED_HTTPS_PENDING;
}

/* D6: AAAA only after the A query found no address. */
static int https_aaaa_next(const wired_https_req* r, int got) {
  return got == DNSSTUB_NOADDR && r->stage == HTTPS_ST_DNS_A;
}

static int https_dns_none(wired_https_req* r, int got) {
  if (got == DNSSTUB_PENDING) {
    return WIRED_HTTPS_PENDING;
  }
  if (https_aaaa_next(r, got)) {
    return https_dns_begin(r, DNSMSG_TYPE_AAAA, HTTPS_ST_DNS_AAAA);
  }
  return https_fail(r, WIRED_HTTPS_E_DNS);
}

static int https_st_dns(wired_https_req* r, u64 now_ms) {
  u8  a[16];
  int got = dnsstub_step(&r->dns, now_ms, a);
  if (got > 0) {
    return https_connect(r, a, (usz)got);
  }
  return https_dns_none(r, got);
}

/* ---- CONNECT -> TLS ---- */

static int https_st_connect(wired_https_req* r, u64 now_ms) {
  int rc = tcpc_ready(r->fd);
  (void)now_ms;
  if (rc == 0) {
    return WIRED_HTTPS_PENDING;
  }
  if (rc < 0) {
    return https_fail(r, WIRED_HTTPS_E_CONNECT);
  }
  return https_tls_begin(r);
}

int (*const https_stages[HTTPS_ST_END])(wired_https_req* r, u64 now) = {
    [HTTPS_ST_DNS_A] = https_st_dns,       [HTTPS_ST_DNS_AAAA] = https_st_dns,
    [HTTPS_ST_CONNECT] = https_st_connect, [HTTPS_ST_TLS] = https_st_io,
    [HTTPS_ST_HTTP] = https_st_io,
};
