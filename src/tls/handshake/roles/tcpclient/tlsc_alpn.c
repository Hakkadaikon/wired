#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 7301 3.1 / IANA: "http/1.1" as a one-entry ProtocolNameList body
 * (length-prefixed): the default offer when tlsc_cfg.alpn is empty. */
static const u8 TLSC_ALPN_DEFAULT[] = {8,   'h', 't', 't', 'p',
                                       '/', '1', '.', '1'};

/* cfg_alpn is unset (the default is offered) or a well-formed, bounded
 * ProtocolNameList body (RFC 7301 3.1): every name non-empty, the
 * length-prefixes exactly fill cfg_alpn, and the total within
 * TLS_ALPN_LIST_MAX (tls_alpn_list_ok). */
int tlsc_alpn_cfg_ok(wired_span cfg_alpn) {
  return cfg_alpn.n == 0 || (cfg_alpn.n <= TLS_ALPN_LIST_MAX &&
                             tls_alpn_list_ok(cfg_alpn.p, 0, cfg_alpn.n));
}

void tlsc_alpn_init(tlsc* c, wired_span cfg_alpn) {
  wired_span dflt = wired_span_of(TLSC_ALPN_DEFAULT, sizeof(TLSC_ALPN_DEFAULT));
  wired_span eff  = cfg_alpn.n ? cfg_alpn : dflt;
  c->alpn_off_n   = (u8)eff.n;
  bytes_memcpy(c->alpn_off, eff.p, eff.n);
}

wired_span tlsc_alpn(const tlsc* c) {
  return wired_span_of(c->alpn_sel, c->alpn_sel_n);
}

/* The outer list length(2) matches the rest of data (RFC 7301 3.1). */
static int tlsc_alpn_list_len_ok(wired_span data) {
  return data.n >= 3 && be_get_be16(data.p) == data.n - 2;
}

/* The server's ALPN reply data is list length(2) + exactly one
 * name length(1) + name, with name set to it. 0 on any framing mismatch
 * (data from the peer: bound-checked). */
static int tlsc_alpn_one_name(wired_span data, wired_span* name) {
  if (!tlsc_alpn_list_len_ok(data)) {
    return 0;
  }
  if (data.p[2] + 3u != data.n) {
    return 0;
  }
  *name = wired_span_of(data.p + 3, data.p[2]);
  return 1;
}

int tlsc_alpn_reply_ok(tlsc* c, wired_span data) {
  wired_span name;
  if (!tlsc_alpn_one_name(data, &name)) {
    return 0;
  }
  if (!tls_alpn_member(c->alpn_off, 0, c->alpn_off_n, name)) {
    return 0;
  }
  c->alpn_sel_n = (u8)name.n;
  bytes_memcpy(c->alpn_sel, name.p, name.n);
  return 1;
}
