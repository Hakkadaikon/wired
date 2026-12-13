#ifndef TESTS_TLS_STCPT_CH_H
#define TESTS_TLS_STCPT_CH_H

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "tls/handshake/core/sdrv/sdrv.h"
#include "tls/handshake/core/tls/cipher.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/x25519.h"

/* Test helper shared by sdrv_tcp_test.c and tlss_test.c: hand-built TLS
 * 1.3 ClientHellos for the TCP mode (session id, P-256-only share, cookie
 * echo). The x25519 share's private key is the bytes 1, 2, ..., 32. */

/* What stcpt_exts puts in the ClientHello. */
typedef struct {
  const char* alpn;      /* space-separated ids; 0 = no ALPN extension */
  int         tp;        /* 1: an empty quic_transport_parameters */
  int         p256_only; /* 1: key_share holds only a P-256 entry */
  int         psk_modes; /* 1: psk_key_exchange_modes [psk_dhe_ke] */
  const u8*   cookie;    /* SDRV_HRR_COOKIE_LEN bytes echoed, or 0 */
  int         early;     /* 1: an empty early_data (RFC 9846 4.3.10) */
} stcpt_opt;

/* The ClientHello body around the extensions. */
typedef struct {
  u8         sid_len; /* legacy_session_id bytes 0xb0, 0xb1, ... */
  wired_span suites;  /* raw 2-byte cipher suites */
  wired_span exts;    /* raw extension TLVs */
} stcpt_ch;

static const u8 stcpt_aes128[] = {0x13, 0x01};

static inline usz stcpt_ext(u8* p, u16 type, wired_span d) {
  be_put_be16(p, type);
  be_put_be16(p + 2, (u16)d.n);
  for (usz i = 0; i < d.n; i++) {
    p[4 + i] = d.p[i];
  }
  return 4 + d.n;
}

static inline void stcpt_cli_pub(u8 pub[32]) {
  u8 priv[32];
  for (usz i = 0; i < 32; i++) {
    priv[i] = (u8)(i + 1);
  }
  wired_x25519_base(pub, priv);
}

/* key_share: one x25519 entry (real public key), or one P-256 entry. */
static inline usz stcpt_keyshare(u8* p, int p256_only) {
  u8 ks[2 + 4 + 65] = {0};
  if (p256_only) {
    be_put_be16(ks, 4 + 65);
    be_put_be16(ks + 2, GROUP_SECP256R1);
    be_put_be16(ks + 4, 65);
    ks[6] = 4;
    return stcpt_ext(p, EXT_KEY_SHARE, wired_span_of(ks, 6 + 65));
  }
  be_put_be16(ks, 4 + 32);
  be_put_be16(ks + 2, GROUP_X25519);
  be_put_be16(ks + 4, 32);
  stcpt_cli_pub(ks + 6);
  return stcpt_ext(p, EXT_KEY_SHARE, wired_span_of(ks, 6 + 32));
}

/* RFC 7301 3.1: ProtocolNameList from the space-separated ids. */
static inline usz stcpt_alpn(u8* p, const char* ids) {
  u8  d[64];
  usz n = 2, len = 0;
  for (const char* c = ids;; c++) {
    if (*c == ' ' || *c == 0) {
      d[n] = (u8)len;
      n += 1 + len;
      len = 0;
    } else {
      d[n + 1 + len++] = (u8)*c;
    }
    if (*c == 0) {
      break;
    }
  }
  be_put_be16(d, (u16)(n - 2));
  return stcpt_ext(p, 0x0010, wired_span_of(d, n));
}

/* RFC 9846 4.3.2: the cookie extension echoing ck. */
static inline usz stcpt_cookie(u8* p, const u8* ck) {
  u8 d[2 + SDRV_HRR_COOKIE_LEN];
  be_put_be16(d, SDRV_HRR_COOKIE_LEN);
  bytes_memcpy(d + 2, ck, SDRV_HRR_COOKIE_LEN);
  return stcpt_ext(p, EXT_COOKIE, wired_span_of(d, sizeof d));
}

static inline usz stcpt_exts(u8* p, const stcpt_opt* o) {
  static const u8 vers[]   = {2, 0x03, 0x04};
  static const u8 sigs[]   = {0, 2, 0x04, 0x03};
  static const u8 groups[] = {0, 4, 0x00, 0x1d, 0x00, 0x17};
  static const u8 modes[]  = {1, 1};
  usz             n        = 0;
  n += stcpt_ext(p + n, EXT_SUPPORTED_VERSIONS, wired_span_of(vers, 3));
  n += stcpt_ext(p + n, EXT_SIGNATURE_ALGORITHMS, wired_span_of(sigs, 4));
  n += stcpt_ext(p + n, EXT_SUPPORTED_GROUPS, wired_span_of(groups, 6));
  n += stcpt_keyshare(p + n, o->p256_only);
  n += o->alpn ? stcpt_alpn(p + n, o->alpn) : 0;
  n += o->tp ? stcpt_ext(p + n, 0x0039, wired_span_of(0, 0)) : 0;
  n += o->psk_modes ? stcpt_ext(p + n, 0x002d, wired_span_of(modes, 2)) : 0;
  n += o->cookie ? stcpt_cookie(p + n, o->cookie) : 0;
  n += o->early ? stcpt_ext(p + n, 0x002a, wired_span_of(0, 0)) : 0;
  return n;
}

static inline usz stcpt_hello(u8* out, const stcpt_ch* in) {
  usz p = 4;
  be_put_be16(out + p, 0x0303);
  p += 2;
  for (usz i = 0; i < 32; i++) {
    out[p++] = (u8)(0xa0 + i);
  }
  out[p++] = in->sid_len;
  for (usz i = 0; i < in->sid_len; i++) {
    out[p++] = (u8)(0xb0 + i);
  }
  be_put_be16(out + p, (u16)in->suites.n);
  bytes_memcpy(out + p + 2, in->suites.p, in->suites.n);
  p += 2 + in->suites.n;
  out[p++] = 1;
  out[p++] = 0;
  be_put_be16(out + p, (u16)in->exts.n);
  bytes_memcpy(out + p + 2, in->exts.p, in->exts.n);
  p += 2 + in->exts.n;
  out[0] = HS_CLIENT_HELLO;
  hs_finish(out, p);
  return p;
}

/* A ClientHello offering only TLS_AES_128_GCM_SHA256 with o's
 * extensions and sid_len session-id bytes. */
static inline usz stcpt_build(u8* out, const stcpt_opt* o, u8 sid_len) {
  u8       exts[512];
  stcpt_ch ch = {
      sid_len, wired_span_of(stcpt_aes128, 2),
      wired_span_of(exts, stcpt_exts(exts, o))};
  return stcpt_hello(out, &ch);
}

#endif
