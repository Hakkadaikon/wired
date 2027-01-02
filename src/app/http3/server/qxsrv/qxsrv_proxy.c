#include "app/http3/server/qxsrv/qxsrv_impl.h"
#include "common/bytes/text/text.h"
#include "common/bytes/util/be.h"
#include "transport/io/socket/pxyhdr/pxyhdr.h"

/* The PROXY protocol on the TCP side (HAProxy's proxy-protocol.txt): off by
 * default; once proxies are configured, only they get in and every
 * connection begins with a header (section 2 forbids guessing). The header
 * collects in the slot's request head buffer, which nothing uses yet. */

_Static_assert(PXYHDR_MAX <= WSHS_HEAD_MAX, "a PROXY header fits in head");

int qxsrv_proxy_conf(qxsrv* q, const wired_srvrun_opt* opt) {
  q->proxy_n = 0;
  if (!opt->qmux_proxy) {
    return 1;
  }
  q->proxy_n = ipnet_list(
      wired_span_cstr(opt->qmux_proxy), q->proxies, QXSRV_PROXY_NETS);
  return q->proxy_n != 0;
}

int qxsrv_proxy_admits(const qxsrv* q, const sockaddr* peer) {
  return !q->proxy_n || ipnet_any(q->proxies, q->proxy_n, peer->addr);
}

static wired_span qxsrv_proxy_hdr(const qxsrv_conn* c) {
  return wired_span_of(c->head, c->head_n);
}

/* The header is whole: TLS starts at the next octet. A header without a
 * client address leaves the connection's own (the proxy's). */
static int qxsrv_proxy_done(qxsrv_conn* c) {
  pxyhdr_addr a;
  int         r = pxyhdr_client(qxsrv_proxy_hdr(c), &a);
  if (r == PXYHDR_TCP) {
    bytes_memcpy(c->peer.addr, a.ip, sizeof c->peer.addr);
    be_put_be16((u8*)&c->peer.port_be, a.port);
  }
  c->head_n = 0;
  c->phase  = QXSRV_TLS;
  c->gone   = r == PXYHDR_BAD;
  return !c->gone;
}

/* After a read of n octets or an error. */
static int qxsrv_proxy_took(qxsrv_conn* c, i64 n) {
  i64 need;
  if (n <= 0) {
    c->gone = n != -WIRED_EAGAIN;
    return 0;
  }
  c->head_n += (usz)n;
  need    = pxyhdr_need(qxsrv_proxy_hdr(c));
  c->gone = need < 0;
  return need ? !c->gone : qxsrv_proxy_done(c);
}

int qxsrv_proxy_read(qxsrv_conn* c) {
  i64 need = pxyhdr_need(qxsrv_proxy_hdr(c));
  return qxsrv_proxy_took(
      c, tcpc_recv(c->fd, wired_mspan_of(c->head + c->head_n, (usz)need)));
}
