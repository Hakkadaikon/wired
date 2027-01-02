#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/handshake/core/tls/chguard.h"
#include "tls/handshake/core/tls/ext_keyshare.h"

/* Is this a ClientHello DTLS 1.3 can go on with? */

/* RFC 9846 4.2.2, RFC 9147 5.3: exactly null compression, no cookie. */
static int dtls13_legacy_ok(const dtls_ch* ch) {
  return ch->cookie.n == 0 && ch->comp.n == 1;
}

/* RFC 9846 4.3.7, 4.3.8: no group twice, no share for an unlisted one. */
static int dtls13_shares_ok(wired_span g, wired_span ks) {
  return chguard_groups_unique(g) && chguard_share_groups_unique(ks) &&
         tls_ext_key_share_listed(ks.p, ks.n, wired_span_of(g.p - 4, g.n + 4));
}

static int dtls13_lists(const dtls_ch* ch, wired_span* g) {
  wired_span s;
  return dtls_ch_ext(ch, DTLS_EXT_SIGALGS, &s) &&
         dtls_ch_ext(ch, DTLS_EXT_GROUPS, g);
}

static int dtls13_x25519(wired_span ks, u8 share[32]) {
  usz n;
  return tls_ext_key_share_scan(ks.p, ks.n, GROUP_X25519, share, &n, 32);
}

static int dtls13_pick(wired_span g, wired_span ks, u8 share[32]) {
  if (!dtls13_shares_ok(g, ks)) {
    return DTLS_A_ILLEGAL;
  }
  return dtls_need(dtls13_x25519(ks, share), DTLS_A_HANDSHAKE);
}

static int dtls13_share(const dtls_ch* ch, u8 share[32]) {
  wired_span ks, g;
  if (!dtls_ch_ext(ch, DTLS_EXT_SHARE, &ks) || !dtls13_lists(ch, &g)) {
    return DTLS_A_MISSING_EXT;
  }
  return dtls13_pick(g, ks, share);
}

static int dtls13_algs(const dtls_ch* ch) {
  return dtls_list16(ch->suites, TLS_AES128_GCM_SHA256) && dtls_ch_algs(ch);
}

int dtls13_check(const dtls_ch* ch, u8 share[32]) {
  int a = dtls_need(dtls13_legacy_ok(ch), DTLS_A_ILLEGAL);
  a     = a ? a : dtls13_share(ch, share);
  return a ? a : dtls_need(dtls13_algs(ch), DTLS_A_HANDSHAKE);
}
