#include "app/dns/dnsstub/dnsstub.h"
#include "common/bytes/iptext/iptext.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "transport/io/socket/io/udp.h"

#define DNSSTUB_KW_LEN 10 /* "nameserver" */

static int dnsstub_is_ws(u8 c);
static usz dnsstub_skip_ws(wired_span l, usz i);
static usz dnsstub_tok_end(wired_span l, usz i);
static int dnsstub_kw_at(wired_span l);
static int dnsstub_addr(wired_span a, dnsstub_ns* ns);
static int dnsstub_ns_line(wired_span l, dnsstub_ns* ns);

static int dnsstub_is_ws(u8 c) { return c == ' ' || c == '\t'; }

static usz dnsstub_skip_ws(wired_span l, usz i) {
  while (i < l.n && dnsstub_is_ws(l.p[i])) {
    i++;
  }
  return i;
}

static usz dnsstub_tok_end(wired_span l, usz i) {
  while (i < l.n && !dnsstub_is_ws(l.p[i])) {
    i++;
  }
  return i;
}

/* resolv(5): the keyword starts the line and whitespace follows it. */
static int dnsstub_kw_at(wired_span l) {
  return l.n > DNSSTUB_KW_LEN &&
         ct_diffn(l.p, (const u8*)"nameserver", DNSSTUB_KW_LEN) == 0 &&
         dnsstub_is_ws(l.p[DNSSTUB_KW_LEN]);
}

/* Dotted IPv4 first, else IPv6 text (common/bytes/iptext). */
static int dnsstub_addr(wired_span a, dnsstub_ns* ns) {
  ns->port   = DNSSTUB_PORT;
  ns->family = WIRED_AF_INET;
  if (iptext_v4_parse(a, ns->ip)) {
    return 1;
  }
  ns->family = WIRED_AF_INET6;
  return iptext_v6_parse(a, ns->ip);
}

/* The first keyword line decides; a later one is never consulted. */
static int dnsstub_ns_line(wired_span l, dnsstub_ns* ns) {
  usz s = dnsstub_skip_ws(l, DNSSTUB_KW_LEN);
  usz e = dnsstub_tok_end(l, s);
  return dnsstub_addr(wired_span_of(l.p + s, e - s), ns);
}

int dnsstub_resolvconf_first_ns(wired_span text, dnsstub_ns* ns) {
  usz i = 0;
  while (i < text.n) {
    usz        e = bytes_find(text, i, '\n');
    wired_span l = wired_span_of(text.p + i, e - i);
    if (dnsstub_kw_at(l)) {
      return dnsstub_ns_line(l, ns);
    }
    i = e + 1;
  }
  return 0;
}
