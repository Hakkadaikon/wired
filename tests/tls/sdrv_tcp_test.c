#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/diag/error/error.h"
#include "ee_find.h"
#include "test.h"
#include "tls/handshake/core/sdrv/sdrv.h"
#include "tls/handshake/core/sdrv/sdrv_impl.h"
#include "tls/handshake/core/tls/binder.h"
#include "tls/handshake/core/tls/cipher.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/x25519.h"

/* sdrv TLS-over-TCP mode (sdrv_set_tcp): no quic_transport_parameters,
 * an echoed legacy_session_id (RFC 9846 4.1.3), ALPN from raw_alpns only,
 * TLS_AES_128_GCM_SHA256 required, no PSK, HRR kept. */

/* What stcpt_exts puts in the ClientHello. */
typedef struct {
  const char* alpn;      /* space-separated ids; 0 = no ALPN extension */
  int         tp;        /* 1: an empty quic_transport_parameters */
  int         p256_only; /* 1: key_share holds only a P-256 entry */
  int         psk_modes; /* 1: psk_key_exchange_modes [psk_dhe_ke] */
  const u8*   cookie;    /* SDRV_HRR_COOKIE_LEN bytes echoed, or 0 */
} stcpt_opt;

/* The ClientHello body around the extensions. */
typedef struct {
  u8         sid_len; /* legacy_session_id bytes 0xb0, 0xb1, ... */
  wired_span suites;  /* raw 2-byte cipher suites */
  wired_span exts;    /* raw extension TLVs */
} stcpt_ch;

static const u8 stcpt_aes128[] = {0x13, 0x01};

static usz stcpt_ext(u8* p, u16 type, wired_span d) {
  be_put_be16(p, type);
  be_put_be16(p + 2, (u16)d.n);
  for (usz i = 0; i < d.n; i++) {
    p[4 + i] = d.p[i];
  }
  return 4 + d.n;
}

static void stcpt_cli_pub(u8 pub[32]) {
  u8 priv[32];
  for (usz i = 0; i < 32; i++) {
    priv[i] = (u8)(i + 1);
  }
  wired_x25519_base(pub, priv);
}

/* key_share: one x25519 entry (real public key), or one P-256 entry. */
static usz stcpt_keyshare(u8* p, int p256_only) {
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
static usz stcpt_alpn(u8* p, const char* ids) {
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
static usz stcpt_cookie(u8* p, const u8* ck) {
  u8 d[2 + SDRV_HRR_COOKIE_LEN];
  be_put_be16(d, SDRV_HRR_COOKIE_LEN);
  bytes_memcpy(d + 2, ck, SDRV_HRR_COOKIE_LEN);
  return stcpt_ext(p, EXT_COOKIE, wired_span_of(d, sizeof d));
}

static usz stcpt_exts(u8* p, const stcpt_opt* o) {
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
  return n;
}

static usz stcpt_hello(u8* out, const stcpt_ch* in) {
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
static usz stcpt_build(u8* out, const stcpt_opt* o, u8 sid_len) {
  u8       exts[512];
  stcpt_ch ch = {
      sid_len, wired_span_of(stcpt_aes128, 2),
      wired_span_of(exts, stcpt_exts(exts, o))};
  return stcpt_hello(out, &ch);
}

static void stcpt_init(sdrv* s, const u8* ticket_key, int tcp) {
  u8 srv_priv[32], srv_pub[32], cert_priv[32];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, ticket_key};
    sdrv_init(s, &in);
  }
  sdrv_set_tcp(s, tcp);
  sdrv_set_raw_alpns(s, "moqt-22qx h3qx-02");
}

static u8 stcpt_sh[512];
static u8 stcpt_fl[SDRV_FLIGHT_MAX];

/* sdrv_build_server_flight into the static buffers; the ServerHello is
 * stcpt_sh, the EncryptedExtensions starts stcpt_fl. */
static int stcpt_flight(sdrv* s) {
  static const u8 random[32] = {1};
  wired_obuf      sh         = obuf_of(stcpt_sh, sizeof stcpt_sh);
  wired_obuf      fl         = obuf_of(stcpt_fl, sizeof stcpt_fl);
  sdrv_flight_out out        = {&sh, &fl};
  return sdrv_build_server_flight(s, random, &out);
}

static sdrv stcpt_s;
static u8   stcpt_buf[2048];

static void test_sdrv_tcp_accepts_ch_without_tp(void) {
  stcpt_opt o = {"moqt-22qx", 0, 0, 0, 0};
  usz       n = stcpt_build(stcpt_buf, &o, 0);
  stcpt_init(&stcpt_s, 0, 1);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(sdrv_last_error(&stcpt_s) == 0);
  CHECK(bytes_span_eq(
      stcpt_s.alpn_tok, wired_span_of((const u8*)"moqt-22qx", 9)));
}

/* RFC 9001 8.2 still holds with TCP mode off. */
static void test_sdrv_quic_still_requires_tp(void) {
  stcpt_opt o = {"moqt-22qx", 0, 0, 0, 0};
  usz       n = stcpt_build(stcpt_buf, &o, 0);
  stcpt_init(&stcpt_s, 0, 0);
  CHECK(!sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(sdrv_last_error(&stcpt_s) == (0x0100 | 109));
}

static void test_sdrv_tcp_ignores_quic_tp_ext(void) {
  stcpt_opt  o = {"moqt-22qx", 1, 0, 0, 0};
  usz        n = stcpt_build(stcpt_buf, &o, 0);
  wired_span d;
  stcpt_init(&stcpt_s, 0, 1);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(stcpt_flight(&stcpt_s));
  CHECK(stcpt_fl[0] == HS_ENCRYPTED_EXT);
  CHECK(!ee_find(stcpt_fl, 0x0039, &d));
  CHECK(ee_find(stcpt_fl, 0x0010, &d));
}

/* RFC 9846 4.1.3: legacy_session_id_echo is the client's bytes. */
static void test_sdrv_tcp_echoes_session_id(void) {
  stcpt_opt o    = {"moqt-22qx", 0, 0, 0, 0};
  usz       n    = stcpt_build(stcpt_buf, &o, 32);
  int       same = 1;
  stcpt_init(&stcpt_s, 0, 1);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(stcpt_s.client_sid_len == 32);
  CHECK(stcpt_flight(&stcpt_s));
  CHECK(stcpt_sh[4 + 34] == 32);
  for (usz i = 0; i < 32; i++) {
    same &= stcpt_s.client_sid[i] == (u8)(0xb0 + i);
    same &= stcpt_sh[4 + 35 + i] == (u8)(0xb0 + i);
  }
  CHECK(same);
}

/* A recv that succeeds but a flight refused with no_application_protocol. */
static void stcpt_expect_120(const char* raw, const char* offer) {
  stcpt_opt o = {offer, 0, 0, 0, 0};
  usz       n = stcpt_build(stcpt_buf, &o, 0);
  stcpt_init(&stcpt_s, 0, 1);
  sdrv_set_raw_alpns(&stcpt_s, raw);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(!stcpt_flight(&stcpt_s));
  CHECK(sdrv_last_error(&stcpt_s) == (0x0100 | 120));
}

static void test_sdrv_tcp_never_selects_h3(void) {
  stcpt_expect_120("h3qx-02", "h3");
}

static void test_sdrv_tcp_never_selects_bare_h3qx(void) {
  stcpt_expect_120("h3qx-02", "h3qx h3"); /* h3 would win over QUIC */
}

/* Over TCP the server's raw ids win even when client order is asked for:
 * the client's first pick, h3, is QUIC-only. */
static void test_sdrv_tcp_server_order_alpn(void) {
  stcpt_opt o = {"h3 moqt-22qx", 0, 0, 0, 0};
  usz       n = stcpt_build(stcpt_buf, &o, 0);
  stcpt_init(&stcpt_s, 0, 1);
  sdrv_set_alpn_client_order(&stcpt_s, 1);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(bytes_span_eq(
      stcpt_s.alpn_tok, wired_span_of((const u8*)"moqt-22qx", 9)));
  CHECK(stcpt_flight(&stcpt_s));
}

/* RFC 7301 3.2 leaves an ALPN-less ClientHello to the server: the
 * configured token is assumed and the EE carries no ALPN. */
static void test_sdrv_tcp_alpn_absent_default(void) {
  stcpt_opt  o = {0, 0, 0, 0, 0};
  usz        n = stcpt_build(stcpt_buf, &o, 0);
  wired_span d;
  stcpt_init(&stcpt_s, 0, 1);
  sdrv_set_alpn_absent(&stcpt_s, "http/1.1");
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(
      bytes_span_eq(stcpt_s.alpn_tok, wired_span_of((const u8*)"http/1.1", 8)));
  CHECK(stcpt_flight(&stcpt_s));
  CHECK(stcpt_fl[0] == HS_ENCRYPTED_EXT);
  CHECK(!ee_find(stcpt_fl, 0x0010, &d));
  CHECK(!ee_find(stcpt_fl, 0x0039, &d));
}

static void test_sdrv_tcp_alpn_absent_refused(void) {
  stcpt_expect_120("moqt-22qx", 0);
}

static void test_sdrv_tcp_requires_aes128gcm(void) {
  static const u8 aes256[] = {0x13, 0x02};
  u8              exts[512];
  stcpt_opt       o  = {"moqt-22qx", 0, 0, 0, 0};
  stcpt_ch        ch = {
      0, wired_span_of(aes256, 2), wired_span_of(exts, stcpt_exts(exts, &o))};
  usz n = stcpt_hello(stcpt_buf, &ch);
  stcpt_init(&stcpt_s, 0, 1);
  CHECK(!sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(sdrv_last_error(&stcpt_s) == (0x0100 | 40));
}

/* A ClientHello offering a ticket sealed under key, with a real binder
 * (RFC 9846 4.3.11.2) over everything before the binders list. */
static usz stcpt_psk_hello(u8* out, const u8* key, int tp) {
  ticket t = {
      .issued_at     = wired_clock_epoch_secs(),
      .lifetime_secs = 7200,
      .suite         = TLS_AES_128_GCM_SHA256,
      .version       = VERSION_1};
  u8        exts[512], psk[TLS_HASH_MAX], d[2 + 2 + TICKET_SEALED_LEN + 4 + 35];
  stcpt_opt o = {"moqt-22qx", tp, 0, 1, 0};
  usz       e = stcpt_exts(exts, &o), n;
  for (usz i = 0; i < TICKET_SECRET_LEN; i++) {
    t.secret[i] = (u8)(0x50 + i);
  }
  bytes_memset(d, 0, sizeof d);
  be_put_be16(d, 2 + TICKET_SEALED_LEN + 4);
  be_put_be16(d + 2, TICKET_SEALED_LEN);
  CHECK(ticket_seal(&t, key, d + 4));
  be_put_be16(d + 4 + TICKET_SEALED_LEN + 4, 33);
  d[4 + TICKET_SEALED_LEN + 6] = 32;
  e += stcpt_ext(exts + e, 0x0029, wired_span_of(d, sizeof d));
  {
    stcpt_ch ch = {0, wired_span_of(stcpt_aes128, 2), wired_span_of(exts, e)};
    n           = stcpt_hello(out, &ch);
  }
  sdrv_psk_from_ticket_secret(&t, psk);
  tls_binder_compute(psk, wired_span_of(out, n - 35), out + n - 32);
  return n;
}

/* RFC 9846 4.3.11: a server may always decline a PSK. The same ticket
 * resumes over QUIC, so only TCP mode declines it. */
static void test_sdrv_tcp_ignores_psk(void) {
  u8  key[TICKET_KEY_LEN];
  usz n;
  for (usz i = 0; i < TICKET_KEY_LEN; i++) {
    key[i] = (u8)(0xc0 + i);
  }
  n = stcpt_psk_hello(stcpt_buf, key, 1);
  stcpt_init(&stcpt_s, key, 0);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(stcpt_s.psk_accepted == 1);
  n = stcpt_psk_hello(stcpt_buf, key, 0);
  stcpt_init(&stcpt_s, key, 1);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(stcpt_s.psk_accepted == 0);
  CHECK(stcpt_s.psk_dhe_ke == 0); /* no ticket is issued */
  CHECK(stcpt_flight(&stcpt_s));
}

/* RFC 9846 4.1.4: the HRR echoes legacy_session_id like a ServerHello. */
static void test_sdrv_tcp_hrr_on_p256_only(void) {
  stcpt_opt  o    = {"moqt-22qx", 0, 1, 0, 0};
  usz        n    = stcpt_build(stcpt_buf, &o, 32);
  wired_obuf out  = obuf_of(stcpt_sh, sizeof stcpt_sh);
  int        same = 1;
  stcpt_init(&stcpt_s, 0, 1);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(sdrv_hrr_pending(&stcpt_s) == 1);
  CHECK(sdrv_build_hrr(&stcpt_s, &out));
  CHECK(stcpt_sh[0] == HS_SERVER_HELLO);
  CHECK(ct_diffn(stcpt_sh + 6, hrr_random, 32) == 0);
  CHECK(stcpt_sh[4 + 34] == 32);
  for (usz i = 0; i < 32; i++) {
    same &= stcpt_sh[4 + 35 + i] == (u8)(0xb0 + i);
  }
  CHECK(same);
}

/* The 32 session-id bytes 0xb0.. at p. */
static int stcpt_sid_at(const u8* p) {
  int same = p[-1] == 32;
  for (usz i = 0; i < 32; i++) {
    same &= p[i] == (u8)(0xb0 + i);
  }
  return same;
}

/* RFC 9846 4.1.4 over TCP end to end: HRR, then ClientHello2 with the
 * x25519 share, the same session id and the echoed cookie -- the retry
 * checks pass and the real ServerHello echoes the session id too. */
static void test_sdrv_tcp_hrr_then_flight(void) {
  stcpt_opt  o1  = {"moqt-22qx", 0, 1, 0, 0};
  usz        n   = stcpt_build(stcpt_buf, &o1, 32);
  wired_obuf hrr = obuf_of(stcpt_sh, sizeof stcpt_sh);
  stcpt_init(&stcpt_s, 0, 1);
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(sdrv_build_hrr(&stcpt_s, &hrr));
  {
    stcpt_opt o2 = {"moqt-22qx", 0, 0, 0, stcpt_s.hrr_cookie};
    n            = stcpt_build(stcpt_buf, &o2, 32);
  }
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(sdrv_last_error(&stcpt_s) == 0);
  CHECK(sdrv_hrr_pending(&stcpt_s) == 0);
  CHECK(stcpt_flight(&stcpt_s));
  CHECK(ct_diffn(stcpt_sh + 6, hrr_random, 32) != 0);
  CHECK(stcpt_sid_at(stcpt_sh + 4 + 35));
  CHECK(be_get_be16(stcpt_sh + 4 + 35 + 32) == TLS_AES_128_GCM_SHA256);
}

/* Chrome's shape: GREASE in suites, extensions, groups, shares and
 * versions; X25519MLKEM768 (0x11ec, 1216-byte share) before x25519 in both
 * supported_groups and key_share; ALPN http/1.1. */
static usz stcpt_chrome_exts(u8* p) {
  static const u8 vers[]   = {6, 0x7a, 0x7a, 0x03, 0x04, 0x03, 0x03};
  static const u8 sigs[]   = {0,    16,   0x04, 0x03, 0x08, 0x04,
                              0x04, 0x01, 0x05, 0x03, 0x08, 0x05,
                              0x05, 0x01, 0x08, 0x06, 0x06, 0x01};
  static const u8 groups[] = {0, 10,   0x2a, 0x2a, 0x11, 0xec,
                              0, 0x1d, 0,    0x17, 0,    0x18};
  static const u8 modes[]  = {1, 1};
  static const u8 one[]    = {0};
  static u8       ks[2 + 5 + 4 + 1216 + 4 + 32];
  usz             k = 2, n = 0;
  be_put_be16(ks + k, 0x2a2a);
  be_put_be16(ks + k + 2, 1);
  k += 5;
  be_put_be16(ks + k, 0x11ec);
  be_put_be16(ks + k + 2, 1216);
  k += 4 + 1216;
  be_put_be16(ks + k, GROUP_X25519);
  be_put_be16(ks + k + 2, 32);
  stcpt_cli_pub(ks + k + 4);
  k += 4 + 32;
  be_put_be16(ks, (u16)(k - 2));
  n += stcpt_ext(p + n, 0x0a0a, wired_span_of(0, 0));
  n += stcpt_ext(p + n, 0x0017, wired_span_of(0, 0));
  n += stcpt_ext(p + n, EXT_SUPPORTED_GROUPS, wired_span_of(groups, 12));
  n += stcpt_ext(p + n, 0x0023, wired_span_of(0, 0));
  n += stcpt_alpn(p + n, "http/1.1");
  n += stcpt_ext(p + n, EXT_SIGNATURE_ALGORITHMS, wired_span_of(sigs, 18));
  n += stcpt_ext(p + n, EXT_KEY_SHARE, wired_span_of(ks, k));
  n += stcpt_ext(p + n, 0x002d, wired_span_of(modes, 2));
  n += stcpt_ext(p + n, EXT_SUPPORTED_VERSIONS, wired_span_of(vers, 7));
  n += stcpt_ext(p + n, 0xfafa, wired_span_of(one, 1));
  return n;
}

static void test_sdrv_tcp_chrome_shape_ch(void) {
  static const u8 suites[] = {0x8a, 0x8a, 0x13, 0x01, 0x13, 0x02, 0x13,
                              0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9};
  static u8       exts[1600];
  stcpt_ch        ch = {
      32, wired_span_of(suites, sizeof suites),
      wired_span_of(exts, stcpt_chrome_exts(exts))};
  usz n = stcpt_hello(stcpt_buf, &ch);
  stcpt_init(&stcpt_s, 0, 1);
  sdrv_set_raw_alpns(&stcpt_s, "moqt-22qx http/1.1");
  CHECK(sdrv_recv_client_hello(&stcpt_s, stcpt_buf, n));
  CHECK(stcpt_s.group == GROUP_X25519);
  CHECK(stcpt_s.hrr_needed == 0);
  CHECK(stcpt_s.cipher_suite == TLS_AES_128_GCM_SHA256);
  CHECK(
      bytes_span_eq(stcpt_s.alpn_tok, wired_span_of((const u8*)"http/1.1", 8)));
  CHECK(stcpt_flight(&stcpt_s));
  CHECK(stcpt_sid_at(stcpt_sh + 4 + 35));
}

void test_sdrv_tcp(void) {
  test_sdrv_tcp_accepts_ch_without_tp();
  test_sdrv_quic_still_requires_tp();
  test_sdrv_tcp_ignores_quic_tp_ext();
  test_sdrv_tcp_echoes_session_id();
  test_sdrv_tcp_never_selects_h3();
  test_sdrv_tcp_never_selects_bare_h3qx();
  test_sdrv_tcp_server_order_alpn();
  test_sdrv_tcp_alpn_absent_default();
  test_sdrv_tcp_alpn_absent_refused();
  test_sdrv_tcp_requires_aes128gcm();
  test_sdrv_tcp_ignores_psk();
  test_sdrv_tcp_hrr_on_p256_only();
  test_sdrv_tcp_hrr_then_flight();
  test_sdrv_tcp_chrome_shape_ch();
}
