#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/dtls/dtls_put.h"
#include "tls/handshake/core/tls/ext_algs.h"

/* What the ClientHello offers beyond the version: SRTP profiles, ALPN,
 * algorithms; and the answers to the first two. */

/* RFC 5764 4.1: UseSRTPData = SRTPProtectionProfiles<2..2^16-1>,
 * srtp_mki<0..255>. */
static int dtls_srtp_list_ok(usz n, usz max) {
  return n >= 2 && n % 2 == 0 && n <= max;
}

static int dtls_srtp_shape(wired_span e) {
  usz n;
  if (e.n < 5) {
    return 0;
  }
  n = be_get_be16(e.p);
  return dtls_srtp_list_ok(n, e.n - 3) && e.n == n + 3 + (usz)e.p[2 + n];
}

/* AEAD first; without a common profile the extension goes unanswered
 * (RFC 5764 4.1.1). */
static u16 dtls_srtp_pick(wired_span list) {
  if (dtls_list16(list, DTLS_SRTP_GCM128)) {
    return DTLS_SRTP_GCM128;
  }
  return dtls_list16(list, DTLS_SRTP_CM80) ? DTLS_SRTP_CM80 : 0;
}

static int dtls_ch_srtp(dtls_ch* ch) {
  wired_span e;
  ch->profile = 0;
  if (!dtls_ch_ext(ch, DTLS_EXT_SRTP, &e)) {
    return 0;
  }
  if (!dtls_srtp_shape(e)) {
    return DTLS_A_DECODE;
  }
  ch->profile = dtls_srtp_pick(wired_span_of(e.p + 2, be_get_be16(e.p)));
  return 0;
}

/* Step over one length-prefixed name. */
static int dtls_alpn_next(wired_span list, usz* at, wired_span* name) {
  if (*at >= list.n || list.p[*at] >= list.n - *at) {
    return 0;
  }
  *name = wired_span_of(list.p + *at + 1, list.p[*at]);
  *at += 1 + name->n;
  return 1;
}

/* Does one of the length-prefixed names in list equal want? */
static int dtls_alpn_has(wired_span list, wired_span want) {
  usz        at = 0;
  wired_span name;
  while (dtls_alpn_next(list, &at, &name)) {
    if (bytes_span_eq(name, want)) {
      return 1;
    }
  }
  return 0;
}

/* RFC 8833 4. */
static wired_span dtls_alpn_pick(wired_span list) {
  wired_span rtc = wired_span_of((const u8*)"webrtc", 6);
  wired_span c   = wired_span_of((const u8*)"c-webrtc", 8);
  if (dtls_alpn_has(list, rtc)) {
    return rtc;
  }
  return dtls_alpn_has(list, c) ? c : wired_span_of(0, 0);
}

static int dtls_alpn_shape(wired_span e) {
  return e.n >= 4 && be_get_be16(e.p) == e.n - 2;
}

/* ALPN is optional (Chrome sends none); an offer without a WebRTC name is
 * for another protocol (RFC 7301 3.2). */
static int dtls_ch_alpn(dtls_ch* ch) {
  wired_span e;
  ch->alpn = wired_span_of(0, 0);
  if (!dtls_ch_ext(ch, DTLS_EXT_ALPN, &e)) {
    return 0;
  }
  if (!dtls_alpn_shape(e)) {
    return DTLS_A_DECODE;
  }
  ch->alpn = dtls_alpn_pick(wired_span_of(e.p + 2, e.n - 2));
  return dtls_need(ch->alpn.n > 0, DTLS_A_NO_ALPN);
}

int dtls_ch_media(dtls_ch* ch) {
  int a = dtls_ch_srtp(ch);
  return a ? a : dtls_ch_alpn(ch);
}

/* tls_ext_*_has take the extension with its 4-byte header. */
static int dtls_ch_x25519(const dtls_ch* ch) {
  wired_span g;
  return dtls_ch_ext(ch, DTLS_EXT_GROUPS, &g) &&
         tls_ext_groups_has(g.p - 4, g.n + 4, GROUP_X25519);
}

int dtls_ch_algs(const dtls_ch* ch) {
  wired_span s;
  return dtls_ch_x25519(ch) && dtls_ch_ext(ch, DTLS_EXT_SIGALGS, &s) &&
         tls_ext_sig_algs_has(s.p - 4, s.n + 4, SIG_ECDSA_SECP256R1_SHA256);
}

/* One profile and an empty srtp_mki (RFC 5764 4.1.3, RFC 8827 6.5). */
static void dtls_put_srtp(wired_obuf* o, u16 profile) {
  if (profile) {
    dtls_put16(o, DTLS_EXT_SRTP);
    dtls_put16(o, 5);
    dtls_put16(o, 2);
    dtls_put16(o, profile);
    dtls_put8(o, 0);
  }
}

static void dtls_put_alpn(wired_obuf* o, wired_span name) {
  if (name.n) {
    dtls_put16(o, DTLS_EXT_ALPN);
    dtls_put16(o, (u16)(name.n + 3));
    dtls_put16(o, (u16)(name.n + 1));
    dtls_put8(o, (u8)name.n);
    dtls_put(o, name.p, name.n);
  }
}

void dtls_put_media(wired_obuf* o, const dtls_ch* ch) {
  dtls_put_srtp(o, ch->profile);
  dtls_put_alpn(o, ch->alpn);
}
