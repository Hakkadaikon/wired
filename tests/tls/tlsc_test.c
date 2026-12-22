#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/asymmetric/ecc/cvecdsa/cvecdsa.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "test.h"
#include "tls/handshake/core/hrr/hrr_build.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/master.h"
#include "tls/handshake/core/tls/schedule.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"
#include "tlsc_openssl_golden.h"
#include "tlsc_openssl_golden_post.h"
#include "tlss_fixture.h"

/* tlsc pinned by OpenSSL traces (tlsc_openssl_golden.h). The error cases
 * re-arrange OpenSSL's own handshake messages: the test derives the
 * server's traffic keys from the seeded x25519 key and OpenSSL's share
 * and re-seals the messages (another record split, order or content). */

#define TLSCT_NOW 20270101000000ull
#define TLSCT_BIG (TLSC_MSGBUF_CAP + 2 * TLSC_RX_CAP)
#define TLSCT_ALL ((usz) - 1)

static tlsc       tlsct_c;
static u8         tlsct_out[1024];
static u8         tlsct_app[TLSC_RX_CAP * 2];
static wired_obuf tlsct_ob, tlsct_ab;
static u8         tlsct_flight[TLSCT_BIG];
static u8         tlsct_msgs[TLSCT_BIG];
static u8         tlsct_msgs2[8192];
static u8         tlsct_mix[8192];

/* Start tlsct_c for host (seed 0..63) trusting root; 1 on success. */
static int tlsct_begin(wired_span root, const char* host, u64 now) {
  u8 seed[64];
  for (usz i = 0; i < 64; i++) {
    seed[i] = (u8)i;
  }
  tlss_fixture_trust(root);
  tlsct_ob = (wired_obuf){tlsct_out, sizeof(tlsct_out), 0};
  tlsct_ab = (wired_obuf){tlsct_app, sizeof(tlsct_app), 0};
  return tlsc_start_seeded(
      &tlsct_c,
      &(tlsc_cfg){
          &tlss_fixture_cs,
          wired_span_of((const u8*)host, wired_cstr_len(host)), now,
          wired_span_of(0, 0)},
      seed, &tlsct_ob);
}

static int tlsct_std(void) {
  int ok = tlsct_begin(
      wired_span_of(tlsco_root, sizeof(tlsco_root)), "nip05.test", TLSCT_NOW);
  tlsct_ob.len = 0;
  return ok;
}

/* Feed p[0..n) in chunks of at most chunk bytes; the final state. */
static int tlsct_feed(const u8* p, usz n, usz chunk) {
  int st = tlsct_c.state;
  for (usz off = 0; off < n && st >= 0;) {
    wired_mspan room = tlsc_room(&tlsct_c);
    usz         k    = n - off < chunk ? n - off : chunk;
    k                = k < room.n ? k : room.n;
    bytes_memcpy(room.p, p + off, k);
    off += k;
    st = tlsc_take(&tlsct_c, k, &tlsct_ob, &tlsct_ab);
  }
  return st;
}

/* The records sent so far equal want[0..n). */
static int tlsct_sent(const u8* want, usz n) {
  return bytes_span_eq(
      wired_span_of(tlsct_out, tlsct_ob.len), wired_span_of(want, n));
}

/* ---- the re-sealing server side ---- */

/* A server flight seen from the seeded client: the ServerHello record
 * and the secrets it yields with the ClientHello ch (a message). */
typedef struct {
  usz        sh_rec;
  transcript tr; /* through the ServerHello */
  u8         hs[32], s_hs[32];
} tlsct_srv;

static void tlsct_secret(
    const u8* base, const char* label, const transcript* tr, u8 out[32]) {
  u8         h[32];
  hkdf_label l;
  transcript_hash(tr, h);
  l = (hkdf_label){label, wired_cstr_len(label), wired_span_of(h, 32)};
  hkdf_expand_label(base, &l, wired_mspan_of(out, 32));
}

static void tlsct_keys(tlsct_srv* s, const u8* srv, wired_span ch) {
  u8              priv[32], spub[32], shared[32];
  serverhello_out o;
  wired_span      sh;
  s->sh_rec = 5 + be_get_be16(srv + 3);
  sh        = wired_span_of(srv + 5, s->sh_rec - 5);
  for (usz i = 0; i < 32; i++) {
    priv[i] = (u8)(32 + i);
  }
  CHECK(tls_parse_server_hello(sh, spub, &o));
  CHECK(wired_x25519(shared, priv, spub));
  tls_handshake_secret(shared, s->hs);
  transcript_init(&s->tr);
  transcript_add(&s->tr, ch.p, ch.n);
  transcript_add(&s->tr, sh.p, sh.n);
  tlsct_secret(s->hs, "s hs traffic", &s->tr, s->s_hs);
}

/* The std ClientHello message (every trace's). */
static wired_span tlsct_ch(void) {
  return wired_span_of(tlsco_ch + 5, sizeof(tlsco_ch) - 5);
}

/* Decrypt every protected record of srv[0..n) (CCS skipped) into msgs:
 * EncryptedExtensions..Finished. Returns their length. */
static usz tlsct_open(const tlsct_srv* s, const u8* srv, usz n, u8* msgs) {
  static u8  rec[TLSC_RX_CAP];
  tlsrec_dir d;
  usz        m = 0;
  tlsrec_keys(&d, s->s_hs);
  for (usz off = s->sh_rec; off < n;) {
    usz        len = 5 + be_get_be16(srv + off + 3);
    u8         type;
    wired_span c = {0};
    bytes_memcpy(rec, srv + off, len);
    off += len;
    if (rec[0] == TLSREC_APPDATA) {
      CHECK(tlsrec_open(&d, wired_mspan_of(rec, len), &type, &c));
      bytes_memcpy(msgs + m, c.p, c.n);
      m += c.n;
    }
  }
  return m;
}

/* Handshake message idx of msgs (header included). */
static wired_span tlsct_msg(const u8* msgs, usz idx) {
  usz off = 0;
  for (usz i = 0; i <= idx; i++) {
    usz len = 4 + ((usz)msgs[off + 1] << 16 | (usz)msgs[off + 2] << 8 |
                   msgs[off + 3]);
    if (i == idx) {
      return wired_span_of(msgs + off, len);
    }
    off += len;
  }
  return wired_span_of(0, 0);
}

/* The std-keyed messages of a trace into msgs; their length. */
static usz tlsct_msgs_of(const u8* srv, usz n, u8* msgs) {
  tlsct_srv s;
  tlsct_keys(&s, srv, tlsct_ch());
  return tlsct_open(&s, srv, n, msgs);
}

/* srv's ServerHello record, then msgs sealed under the keys for ch in
 * records of at most chunk bytes, into tlsct_flight; its length. */
static usz tlsct_reseal(
    const u8* srv, wired_span ch, wired_span msgs, usz chunk) {
  tlsct_srv  s;
  tlsrec_dir d;
  wired_obuf ob = {tlsct_flight, sizeof(tlsct_flight), 0};
  tlsct_keys(&s, srv, ch);
  tlsrec_keys(&d, s.s_hs);
  bytes_memcpy(tlsct_flight, srv, s.sh_rec);
  ob.len = s.sh_rec;
  for (usz off = 0; off < msgs.n; off += chunk) {
    usz k = msgs.n - off < chunk ? msgs.n - off : chunk;
    CHECK(
        tlsrec_seal(
            &d, TLSREC_HANDSHAKE, wired_span_of(msgs.p + off, k), &ob) != 0);
  }
  return ob.len;
}

/* Concatenate n message spans into out; the length. */
static usz tlsct_cat(const wired_span* m, usz n, u8* out) {
  usz len = 0;
  for (usz i = 0; i < n; i++) {
    bytes_memcpy(out + len, m[i].p, m[i].n);
    len += m[i].n;
  }
  return len;
}

static const u8 tlsct_cn[2] = {1, 0}; /* warning, close_notify */

static int  tlsct_after_open(u8 type, wired_span content);
static void tlsct_ap(const char* label, tlsrec_dir* d);

/* ---- the alert the client sends when it aborts (RFC 9846 6.2) ---- */

/* The bytes tlsct_out[off..len) are exactly one alert record {fatal,
 * desc}: with d == 0 the 7 plaintext bytes (RFC 9846 5.1: record version
 * 0x0303), else one record that opens under d (7.3). */
static int tlsct_out_alert(usz off, tlsrec_dir* d, u8 desc) {
  const u8   plain[7] = {TLSREC_ALERT, 3, 3, 0, 2, 2, desc};
  u8         type     = 0;
  wired_span c        = {0};
  usz        n        = tlsct_ob.len - off;
  if (d == 0) {
    return bytes_span_eq(
        wired_span_of(tlsct_out + off, n), wired_span_of(plain, 7));
  }
  return n == 24 &&
         tlsrec_open(d, wired_mspan_of(tlsct_out + off, n), &type, &c) &&
         type == TLSREC_ALERT && bytes_span_eq(c, wired_span_of(plain + 5, 2));
}

/* The client handshake write key of the p256 trace for ClientHello ch. */
static void tlsct_chs(wired_span ch, tlsrec_dir* d) {
  tlsct_srv s;
  u8        secret[32];
  tlsct_keys(&s, tlsco_p256_srv, ch);
  tlsct_secret(s.hs, "c hs traffic", &s.tr, secret);
  tlsrec_keys(d, secret);
}

/* One alert {fatal, desc} at off: under the std client handshake key... */
static int tlsct_hs_alert(usz off, u8 desc) {
  tlsrec_dir d;
  tlsct_chs(tlsct_ch(), &d);
  return tlsct_out_alert(off, &d, desc);
}

/* ...or after the client Finished, under the client application key
 * (clobbers tlsct_msgs). */
static int tlsct_ap_alert(u8 desc) {
  tlsrec_dir d;
  tlsct_ap("c ap traffic", &d);
  return tlsct_out_alert(sizeof(tlsco_p256_cfin), &d, desc);
}

/* Nothing but the client Finished was sent. */
static int tlsct_ap_silent(void) {
  return tlsct_ob.len == sizeof(tlsco_p256_cfin);
}

/* ---- OpenSSL traces ---- */

static void test_tlsc_openssl_trace(void) {
  u8         seed[64] = {0};
  wired_span host     = wired_span_of((const u8*)"nip05.test", 10);
  u8         rec[64];
  wired_obuf rb = {rec, sizeof(rec), 0};
  CHECK(tlsct_begin(
      wired_span_of(tlsco_root, sizeof(tlsco_root)), "nip05.test", TLSCT_NOW));
  CHECK(tlsct_sent(tlsco_ch, sizeof(tlsco_ch)));
  CHECK(tlsc_seal(&tlsct_c, host, &rb) == 0); /* not open yet */
  tlsct_ob.len = 0;
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_p256_cfin, sizeof(tlsco_p256_cfin)));
  CHECK(tlsc_seal(&tlsct_c, host, &rb) == 5 + 10 + 1 + 16);
  {
    tlsrec_dir d;
    u8         type = 0;
    wired_span c    = {0};
    tlsct_ap("c ap traffic", &d);
    CHECK(tlsrec_open(&d, wired_mspan_of(rec, rb.len), &type, &c));
    CHECK(type == TLSREC_APPDATA && bytes_span_eq(c, host));
  }
  /* one byte per tlsc_take: the same Finished */
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), 1) == TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_p256_cfin, sizeof(tlsco_p256_cfin)));
  /* refused configurations; the RNG entry point draws a fresh hello */
  CHECK(!tlsc_start_seeded(
      &tlsct_c,
      &(tlsc_cfg){
          &tlss_fixture_cs, wired_span_of(0, 0), TLSCT_NOW,
          wired_span_of(0, 0)},
      seed, &tlsct_ob));
  CHECK(tlsct_c.state == TLSC_ERR);
  CHECK(!tlsc_start_seeded(
      &tlsct_c,
      &(tlsc_cfg){
          &tlss_fixture_cs, wired_span_of(tlsct_msgs, 254), 1,
          wired_span_of(0, 0)},
      seed, &tlsct_ob));
  CHECK(!tlsc_start_seeded(
      &tlsct_c, &(tlsc_cfg){&tlss_fixture_cs, host, 0, wired_span_of(0, 0)},
      seed, &tlsct_ob));
  tlsct_ob.len = 0;
  CHECK(tlsc_start(
      &tlsct_c,
      &(tlsc_cfg){&tlss_fixture_cs, host, TLSCT_NOW, wired_span_of(0, 0)},
      &tlsct_ob));
  CHECK(tlsct_ob.len == sizeof(tlsco_ch) && !tlsct_sent(tlsco_ch, 157));
}

/* RFC 9846 F.1: once open, the x25519 key and the handshake secrets are
 * erased; the application traffic secrets KeyUpdate needs stay. */
static void test_tlsc_hs_secrets_wiped_on_open(void) {
  static const u8 zero[32] = {0};
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(ct_diffn(tlsct_c.priv, zero, 32) == 0);
  CHECK(ct_diffn(tlsct_c.hs, zero, 32) == 0);
  CHECK(ct_diffn(tlsct_c.c_hs, zero, 32) == 0);
  CHECK(ct_diffn(tlsct_c.s_hs, zero, 32) == 0);
  CHECK(ct_diffn(tlsct_c.c_ap, zero, 32) != 0);
  CHECK(ct_diffn(tlsct_c.s_ap, zero, 32) != 0);
}

/* RFC 9846 4.7.1: OpenSSL's NewSessionTickets are skipped; the response
 * arrives and close_notify ends the stream. */
static void test_tlsc_nst_ignored(void) {
  static const char want[] = "HTTP/1.0 200 ok";
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(
      tlsct_feed(tlsco_p256_post, sizeof(tlsco_p256_post), TLSCT_ALL) ==
      TLSC_CLOSED);
  CHECK(tlsct_ab.len > 1000);
  CHECK(bytes_span_eq(
      wired_span_of(tlsct_app, sizeof(want) - 1),
      wired_span_of((const u8*)want, sizeof(want) - 1)));
}

static void test_tlsc_cv_p384(void) {
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_p384_srv, sizeof(tlsco_p384_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_p384_cfin, sizeof(tlsco_p384_cfin)));
}

static void test_tlsc_no_alpn_accepted(void) {
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_noalpn_srv, sizeof(tlsco_noalpn_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_noalpn_cfin, sizeof(tlsco_noalpn_cfin)));
}

/* [leaf, inter, root2]: only the prefix [leaf, inter] validates. */
static void test_tlsc_extra_cross_cert_tail(void) {
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_extra_srv, sizeof(tlsco_extra_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_extra_cfin, sizeof(tlsco_extra_cfin)));
  CHECK(tlsct_c.chain_tries == 1); /* k = 3 ends at root2: not tried */
}

static void test_tlsc_untrusted_root(void) {
  CHECK(tlsct_begin(
      wired_span_of(tlsco_root2, sizeof(tlsco_root2)), "nip05.test",
      TLSCT_NOW));
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_ERR_CERT);
  CHECK(tlsct_hs_alert(sizeof(tlsco_ch), 42));
}

/* The PKI is valid 2026-11-30 .. 2036-11-27. */
static void test_tlsc_expired(void) {
  wired_span root = wired_span_of(tlsco_root, sizeof(tlsco_root));
  CHECK(tlsct_begin(root, "nip05.test", 20370101000000ull));
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_ERR_CERT);
  CHECK(tlsct_hs_alert(sizeof(tlsco_ch), 42));
  CHECK(tlsct_begin(root, "nip05.test", 20260101000000ull));
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_ERR_CERT);
  CHECK(tlsct_hs_alert(sizeof(tlsco_ch), 42));
}

/* ---- re-sealed flights ---- */

/* OpenSSL's p256 messages re-sealed for another host's ClientHello: the
 * chain is fine, the leaf does not name the host. */
static void test_tlsc_hostname_mismatch(void) {
  usz m = tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  wired_span ch;
  tlsrec_dir d;
  usz        n;
  CHECK(tlsct_begin(
      wired_span_of(tlsco_root, sizeof(tlsco_root)), "other.test", TLSCT_NOW));
  ch = wired_span_of(tlsct_out + 5, tlsct_ob.len - 5);
  n  = tlsct_reseal(
      tlsco_p256_srv, ch, wired_span_of(tlsct_msgs, m), TLSREC_PLAIN_MAX);
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR_CERT);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT);
  tlsct_chs(ch, &d);
  CHECK(tlsct_out_alert(5 + ch.n, &d, 42));
}

static void test_tlsc_bad_finished(void) {
  usz m = tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  usz n;
  tlsct_msgs[m - 1] ^= 1;
  n = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(), wired_span_of(tlsct_msgs, m),
      TLSREC_PLAIN_MAX);
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_FIN && tlsct_hs_alert(0, 51));
}

/* The p384 leaf with the p256 leaf's signature, and the p256 leaf with
 * a signature over another transcript (the noalpn trace's). */
static void test_tlsc_cv_wrong_key(void) {
  wired_span m[4];
  usz        n;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  tlsct_msgs_of(tlsco_p384_srv, sizeof(tlsco_p384_srv), tlsct_msgs2);
  m[0] = tlsct_msg(tlsct_msgs, 0);
  m[1] = tlsct_msg(tlsct_msgs2, 1);
  m[2] = tlsct_msg(tlsct_msgs, 2);
  m[3] = tlsct_msg(tlsct_msgs, 3);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 4, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR_CERT);
  CHECK(tlsct_c.stage == TLSC_WAIT_CV && tlsct_hs_alert(0, 51));
  tlsct_msgs_of(tlsco_noalpn_srv, sizeof(tlsco_noalpn_srv), tlsct_msgs2);
  m[1] = tlsct_msg(tlsct_msgs, 1);
  m[2] = tlsct_msg(tlsct_msgs2, 2);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 4, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR_CERT);
  CHECK(tlsct_c.stage == TLSC_WAIT_CV && tlsct_hs_alert(0, 51));
}

/* RFC 9846 4.2.4: a HelloRetryRequest (x25519 refused) ends it. */
static void test_tlsc_hrr_fails(void) {
  u8 rec[128];
  bytes_memcpy(rec, tlsco_p256_srv, 95);
  bytes_memcpy(rec + 5 + 4 + 2, hrr_random, 32);
  CHECK(tlsct_std());
  CHECK(tlsct_feed(rec, 95, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 47)); /* the tlsdriver ruling */
}

/* RFC 9846 4.2.3 / E.1: a TLS 1.2 ServerHello (no supported_versions)
 * is a definitive error, never a wait. */
static void test_tlsc_tls12_serverhello(void) {
  u8 rec[5 + 42]          = {TLSREC_HANDSHAKE, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3};
  rec[5 + 4 + 2 + 32 + 1] = 0xc0; /* ECDHE_RSA_WITH_AES_128_GCM_SHA256 */
  rec[5 + 4 + 2 + 32 + 2] = 0x2f;
  CHECK(tlsct_std());
  CHECK(tlsct_feed(rec, sizeof(rec), TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 70)); /* protocol_version */
}

/* RFC 9846 4.1: Certificate before EncryptedExtensions. */
static void test_tlsc_out_of_order(void) {
  wired_span m[4];
  usz        n;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  m[0] = tlsct_msg(tlsct_msgs, 1);
  m[1] = tlsct_msg(tlsct_msgs, 0);
  m[2] = tlsct_msg(tlsct_msgs, 2);
  m[3] = tlsct_msg(tlsct_msgs, 3);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 4, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_EE && tlsct_hs_alert(0, 10));
}

/* RFC 9846 6: any alert other than close_notify after the handshake is
 * fatal; close_notify before it is a failure too, and once keys are in
 * use an unprotected alert or a late ChangeCipherSpec is rejected (no
 * truncation by an injected plaintext close_notify). */
static void test_tlsc_alert(void) {
  static const u8 fail[7]  = {TLSREC_ALERT, 3, 3, 0, 2, 2, 40};
  static const u8 close[7] = {TLSREC_ALERT, 3, 3, 0, 2, 1, 0};
  static const u8 ccs[6]   = {TLSREC_CCS, 3, 3, 0, 1, 1};
  CHECK(tlsct_std());
  CHECK(tlsct_feed(fail, 7, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ob.len == 0); /* RFC 9846 6.2: no answer to an alert */
  CHECK(tlsct_std());
  CHECK(tlsct_feed(close, 7, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ob.len == 0);
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(tlsct_feed(close, 7, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10)); /* an unprotected record after the keys */
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(tlsct_feed(ccs, 6, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10));
}

/* 1 when every byte of both record directions is zero. */
static int tlsct_dirs_zero(void) {
  const u8* p = (const u8*)&tlsct_c.rd;
  const u8* q = (const u8*)&tlsct_c.wr;
  u8        d = 0;
  for (usz i = 0; i < sizeof(tlsrec_dir); i++) {
    d |= p[i] | q[i];
  }
  return d == 0;
}

/* RFC 9846 6: once its alert is out, a failed client forgets both record
 * directions' keys, like tlss (expanded AES/GHASH keys included). */
static void test_tlsc_fail_forgets_dirs(void) {
  static const u8 ccs[6] = {TLSREC_CCS, 3, 3, 0, 1, 1};
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_OPEN);
  CHECK(!tlsct_dirs_zero());
  CHECK(tlsct_feed(ccs, 6, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10)); /* the alert still went out under wr */
  CHECK(tlsct_dirs_zero());
}

/* EncryptedExtensions..Finished in one record: the same Finished. */
static void test_tlsc_msgs_coalesced_one_record(void) {
  usz m = tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  usz n =
      tlsct_reseal(tlsco_p256_srv, tlsct_ch(), wired_span_of(tlsct_msgs, m), m);
  CHECK(n == 95 + 5 + m + 1 + 16);
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_p256_cfin, sizeof(tlsco_p256_cfin)));
}

/* 100-byte records split every message; and a Certificate longer than
 * TLSC_MSGBUF_CAP fails once the buffer is full, not at the deadline. */
static void test_tlsc_cert_split_across_records(void) {
  usz m = tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  usz n = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(), wired_span_of(tlsct_msgs, m), 100);
  usz ee = tlsct_msg(tlsct_msgs, 0).n;
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_p256_cfin, sizeof(tlsco_p256_cfin)));
  bytes_memset(tlsct_msgs + ee, 0, TLSC_MSGBUF_CAP + 4);
  tlsct_msgs[ee]     = 11;
  tlsct_msgs[ee + 1] = (u8)(TLSC_MSGBUF_CAP >> 16);
  tlsct_msgs[ee + 2] = (u8)(TLSC_MSGBUF_CAP >> 8);
  n                  = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_msgs, ee + TLSC_MSGBUF_CAP + 4), TLSREC_PLAIN_MAX);
  CHECK(tlsct_std());
  /* the header alone decides: SH record + the first 16 KiB record */
  CHECK(
      tlsct_feed(tlsct_flight, 95 + 5 + TLSREC_PLAIN_MAX + 17, TLSCT_ALL) ==
      TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT);
  CHECK(tlsct_hs_alert(0, 80)); /* internal_error: our buffer, not the peer */
}

/* ---- malformed input ---- */

/* The std p256 ServerHello record, then one record of inner type type
 * holding content under the server handshake key; the flight length. */
static usz tlsct_reseal1(u8 type, wired_span content) {
  tlsct_srv  s;
  tlsrec_dir d;
  wired_obuf ob = {tlsct_flight, sizeof(tlsct_flight), 95};
  tlsct_keys(&s, tlsco_p256_srv, tlsct_ch());
  tlsrec_keys(&d, s.s_hs);
  bytes_memcpy(tlsct_flight, tlsco_p256_srv, 95);
  CHECK(tlsrec_seal(&d, type, content, &ob) != 0);
  return ob.len;
}

/* The state after feeding flight[0..n) to a fresh std client. */
static int tlsct_run(const u8* flight, usz n) {
  CHECK(tlsct_std());
  return tlsct_feed(flight, n, TLSCT_ALL);
}

/* An application traffic secret (label "s ap traffic" or "c ap
 * traffic") of the std p256 handshake, derived by the test. */
static void tlsct_ap_secret(const char* label, u8 secret[32]) {
  tlsct_srv s;
  u8        master[32];
  usz m = tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  tlsct_keys(&s, tlsco_p256_srv, tlsct_ch());
  transcript_add(&s.tr, tlsct_msgs, m);
  tls_master_secret(s.hs, master);
  tlsct_secret(master, label, &s.tr, secret);
}

/* ...and the record keys it yields (RFC 9846 7.3). */
static void tlsct_ap(const char* label, tlsrec_dir* d) {
  u8 secret[32];
  tlsct_ap_secret(label, secret);
  tlsrec_keys(d, secret);
}

/* n protected records (inner types[i], contents c[i]) after the std p256
 * handshake, fed in one tlsc_take each chunk; the state. */
static int tlsct_after_open_n(
    const u8* types, const wired_span* c, usz n, usz chunk) {
  static u8  rec[2 * TLSC_RX_CAP];
  wired_obuf rb = {rec, sizeof(rec), 0};
  tlsrec_dir d;
  tlsct_ap("s ap traffic", &d);
  for (usz i = 0; i < n; i++) {
    CHECK(tlsrec_seal(&d, types[i], c[i], &rb) != 0);
  }
  CHECK(tlsct_run(tlsco_p256_srv, sizeof(tlsco_p256_srv)) == TLSC_OPEN);
  return tlsct_feed(rec, rb.len, chunk);
}

/* One protected record of inner type type after the std p256 handshake;
 * the state. */
static int tlsct_after_open(u8 type, wired_span content) {
  return tlsct_after_open_n(&type, &content, 1, TLSCT_ALL);
}

/* Two protected records {a, b} after the std p256 handshake; the state. */
static int tlsct_after_open2(u8 ta, wired_span a, u8 tb, wired_span b) {
  const u8         t[2] = {ta, tb};
  const wired_span c[2] = {a, b};
  return tlsct_after_open_n(t, c, 2, TLSCT_ALL);
}

/* RFC 9846 6.1: a protected warning user_canceled after the handshake
 * keeps the stream open until close_notify; before the handshake ends,
 * repeated, or at fatal level it is an error. */
static void test_tlsc_user_canceled_table(void) {
  static const u8 plain[7] = {TLSREC_ALERT, 3, 3, 0, 2, 1, 90};
  static const u8 uc[2]    = {1, 90};
  static const u8 hf[2]    = {2, 40};
  static const u8 fuc[2]   = {2, 90};
  static const u8 x[1]     = {'x'};
  wired_span      u        = wired_span_of(uc, 2);
  /* during the handshake: plaintext, or protected in place of EE */
  CHECK(tlsct_run(plain, 7) == TLSC_ERR);
  CHECK(tlsct_run(tlsct_flight, tlsct_reseal1(TLSREC_ALERT, u)) == TLSC_ERR);
  CHECK(
      tlsct_after_open2(
          TLSREC_ALERT, u, TLSREC_ALERT, wired_span_of(tlsct_cn, 2)) ==
      TLSC_CLOSED);
  CHECK(
      tlsct_after_open2(TLSREC_ALERT, u, TLSREC_APPDATA, wired_span_of(x, 1)) ==
      TLSC_OPEN);
  CHECK(tlsct_ab.len == 1 && tlsct_app[0] == 'x');
  CHECK(tlsct_after_open2(TLSREC_ALERT, u, TLSREC_ALERT, u) == TLSC_ERR);
  CHECK(
      tlsct_after_open2(TLSREC_ALERT, u, TLSREC_ALERT, wired_span_of(hf, 2)) ==
      TLSC_ERR);
  CHECK(tlsct_after_open(TLSREC_ALERT, wired_span_of(fuc, 2)) == TLSC_ERR);
  /* data after close_notify in the same read MUST be ignored */
  CHECK(
      tlsct_after_open2(
          TLSREC_ALERT, wired_span_of(tlsct_cn, 2), TLSREC_APPDATA,
          wired_span_of(x, 1)) == TLSC_CLOSED);
  CHECK(tlsct_ab.len == 0);
}

/* ServerHello checks, each on a copy of OpenSSL's record fed alone: a
 * good one leaves the handshake pending. */
static void test_tlsc_sh_checks(void) {
  u8 rec[128];
  bytes_memcpy(rec, tlsco_p256_srv, 95);
  CHECK(tlsct_run(rec, 95) == TLSC_HANDSHAKE);
  rec[5 + 4 + 35 + 1] = 0x02; /* TLS_AES_256_GCM_SHA384 */
  CHECK(tlsct_run(rec, 95) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 47));
  bytes_memcpy(rec, tlsco_p256_srv, 95);
  bytes_memset(rec + 95 - 32, 0, 32); /* RFC 7748 6.1: all-zero secret */
  CHECK(tlsct_run(rec, 95) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 47));
  /* a legacy_session_id we never sent */
  bytes_memcpy(rec, tlsco_p256_srv, 5 + 4 + 34);
  rec[4] += 1, rec[8] += 1;
  rec[5 + 4 + 34] = 1;
  rec[5 + 4 + 35] = 7;
  bytes_memcpy(rec + 5 + 4 + 36, tlsco_p256_srv + 5 + 4 + 35, 95 - 44);
  CHECK(tlsct_run(rec, 96) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 47));
  /* RFC 9846 5.1: bytes after the ServerHello in its record */
  bytes_memcpy(rec, tlsco_p256_srv, 95);
  rec[4] += 2, rec[95] = 8, rec[96] = 0;
  CHECK(tlsct_run(rec, 97) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 10));
}

/* The OpenSSL ServerHello record with x appended after its last extension,
 * every enclosing length grown by x.n plus grow bytes of the key_share
 * extension length (ext at rec[55], length at rec[57..58]); runs it. */
static int tlsct_sh_appended(wired_span x, u8 ks_grow) {
  u8 rec[128];
  bytes_memcpy(rec, tlsco_p256_srv, 95);
  bytes_memcpy(rec + 95, x.p, x.n);
  rec[4] += (u8)x.n;  /* record length 0x5a */
  rec[8] += (u8)x.n;  /* handshake length 0x56 */
  rec[48] += (u8)x.n; /* extensions length 0x2e */
  rec[58] += ks_grow;
  return tlsct_run(rec, 95 + x.n);
}

/* RFC 9846 4.2.3/4.3, pinned to the OpenSSL capture: the ServerHello body
 * is rec[9..95): session_id length rec[43] = 0, cipher_suite rec[44..45],
 * compression rec[46], extensions length rec[47..48], supported_versions at
 * rec[49], key_share at rec[55]. */
static void test_tlsc_sh_9846_checks(void) {
  static const u8 psk[6]  = {0x00, 0x29, 0x00, 0x02, 0x00, 0x00};
  static const u8 zero[2] = {0, 0};
  u8              rec[128];
  bytes_memcpy(rec, tlsco_p256_srv, 95);
  CHECK(tlsct_run(rec, 95) == TLSC_HANDSHAKE);
  rec[5 + 4 + 37] = 1; /* legacy_compression_method */
  CHECK(tlsct_run(rec, 95) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 47));
  CHECK(tlsct_sh_appended(wired_span_of(psk, 6), 0) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 110));
  CHECK(tlsct_sh_appended(wired_span_of(zero, 1), 1) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 50));
  CHECK(tlsct_sh_appended(wired_span_of(zero, 2), 0) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 50));
  CHECK(tlsct_sh_appended(wired_span_of(zero, 0), 0) == TLSC_HANDSHAKE);
}

/* EncryptedExtensions framing and ALPN (RFC 7301 3.1: the one offered). */
static void test_tlsc_ee_checks(void) {
  static const u8 h2[] = {8, 0, 0, 11, 0, 9, 0, 16, 0, 5, 0, 3, 2, 'h', '2'};
  static const u8 shorthdr[] = {8, 0, 0, 5, 0, 3, 0, 1, 0};
  static const u8 overrun[]  = {8, 0, 0, 6, 0, 4, 0, 0, 0, 9};
  static const u8 badlen[]   = {8, 0, 0, 2, 0, 1};
  static const u8 empty[]    = {8, 0, 0, 2, 0, 0};
  CHECK(
      tlsct_run(
          tlsct_flight,
          tlsct_reseal1(TLSREC_HANDSHAKE, wired_span_of(empty, 6))) ==
      TLSC_HANDSHAKE);
  CHECK(
      tlsct_run(
          tlsct_flight,
          tlsct_reseal1(TLSREC_HANDSHAKE, wired_span_of(h2, sizeof(h2)))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 47));
  CHECK(
      tlsct_run(
          tlsct_flight,
          tlsct_reseal1(
              TLSREC_HANDSHAKE, wired_span_of(shorthdr, sizeof(shorthdr)))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 50));
  CHECK(
      tlsct_run(
          tlsct_flight,
          tlsct_reseal1(
              TLSREC_HANDSHAKE, wired_span_of(overrun, sizeof(overrun)))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 50));
  CHECK(
      tlsct_run(
          tlsct_flight,
          tlsct_reseal1(TLSREC_HANDSHAKE, wired_span_of(badlen, 6))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 50));
}

/* Record-level and message-level misuse. */
static void test_tlsc_malformed(void) {
  static const u8 ccs2[6] = {TLSREC_CCS, 3, 3, 0, 1, 2};
  static const u8 x[1]    = {'x'};
  static const u8 fail[2] = {2, 40};
  wired_span      cert;
  usz             m, n;
  CHECK(tlsct_run(ccs2, 6) == TLSC_ERR); /* CCS other than 0x01 */
  CHECK(tlsct_out_alert(0, 0, 10));
  /* protected application data, CCS or an unknown type mid-handshake,
   * and an empty handshake fragment */
  CHECK(
      tlsct_run(
          tlsct_flight, tlsct_reseal1(TLSREC_APPDATA, wired_span_of(x, 1))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 10));
  CHECK(
      tlsct_run(tlsct_flight, tlsct_reseal1(TLSREC_CCS, wired_span_of(x, 1))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 10));
  CHECK(
      tlsct_run(tlsct_flight, tlsct_reseal1(24, wired_span_of(x, 1))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 10));
  CHECK(
      tlsct_run(
          tlsct_flight, tlsct_reseal1(TLSREC_HANDSHAKE, wired_span_of(x, 0))) ==
      TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 10));
  /* a protected alert other than close_notify after the handshake */
  CHECK(tlsct_after_open(TLSREC_ALERT, wired_span_of(fail, 2)) == TLSC_ERR);
  CHECK(tlsct_ap_silent());
  /* more bytes than tlsc_room offered: a caller bug, nothing is sent */
  CHECK(tlsct_std());
  CHECK(tlsc_take(&tlsct_c, TLSC_RX_CAP + 1, &tlsct_ob, &tlsct_ab) == TLSC_ERR);
  CHECK(tlsct_ob.len == 0);
  /* RFC 9846 4.5.1: a certificate_request_context we never asked for */
  m    = tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  cert = tlsct_msg(tlsct_msgs, 1);
  n    = tlsct_msg(tlsct_msgs, 0).n;
  bytes_memcpy(tlsct_mix, tlsct_msgs, n);
  bytes_memcpy(tlsct_mix + n, cert.p, 5);
  tlsct_mix[n + 3] += 1, tlsct_mix[n + 4] = 1, tlsct_mix[n + 5] = 0;
  bytes_memcpy(tlsct_mix + n + 6, cert.p + 5, cert.n - 5);
  CHECK(
      tlsct_run(
          tlsct_flight, tlsct_reseal(
                            tlsco_p256_srv, tlsct_ch(),
                            wired_span_of(tlsct_mix, n + cert.n + 1),
                            TLSREC_PLAIN_MAX)) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 47));
  /* RFC 9846 5.1: bytes after the server Finished in its record */
  tlsct_msgs[m] = 4, tlsct_msgs[m + 1] = 0;
  CHECK(
      tlsct_run(
          tlsct_flight,
          tlsct_reseal(
              tlsco_p256_srv, tlsct_ch(), wired_span_of(tlsct_msgs, m + 2),
              TLSREC_PLAIN_MAX)) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 10));
}

/* EncryptedExtensions run alone after the ServerHello; the state. */
static int tlsct_ee_run(const u8* ee, usz n) {
  return tlsct_run(
      tlsct_flight, tlsct_reseal1(TLSREC_HANDSHAKE, wired_span_of(ee, n)));
}

/* RFC 9846 4.3: only server_name, supported_groups and ALPN, each once. */
static void test_tlsc_ee_allowed_only(void) {
  static const u8 ok[]          = {8, 0, 0,  14, 0, 12, 0, 0, 0,
                                   0, 0, 10, 0,  4, 0,  2, 0, 0x1d};
  static const u8 rsl[]         = {8, 0, 0, 8, 0, 6, 0, 0x1c, 0, 2, 0x40, 0};
  static const u8 dup_g[]       = {8, 0, 0, 14, 0,  12, 0, 10, 0,
                                   2, 0, 0, 0,  10, 0,  2, 0,  0};
  static const u8 dup_s[]       = {8, 0, 0, 10, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0};
  u8              dup_a[6 + 30] = {8, 0, 0, 32, 0, 30};
  static const u8 alpn[]        = {0,   16,  0,   11,  0,   9,   8,  'h',
                                   't', 't', 'p', '/', '1', '.', '1'};
  bytes_memcpy(dup_a + 6, alpn, 15);
  bytes_memcpy(dup_a + 21, alpn, 15);
  CHECK(tlsct_ee_run(ok, sizeof(ok)) == TLSC_HANDSHAKE);
  dup_a[3] = 17, dup_a[5] = 15;
  CHECK(tlsct_ee_run(dup_a, 6 + 15) == TLSC_HANDSHAKE); /* one ALPN */
  dup_a[3] = 32, dup_a[5] = 30;
  CHECK(tlsct_ee_run(dup_a, sizeof(dup_a)) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 47));
  CHECK(tlsct_ee_run(rsl, sizeof(rsl)) == TLSC_ERR); /* record_size_limit */
  CHECK(tlsct_hs_alert(0, 110));
  CHECK(tlsct_ee_run(dup_g, sizeof(dup_g)) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 47));
  CHECK(tlsct_ee_run(dup_s, sizeof(dup_s)) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 47));
}

/* Offset of extension type t in EncryptedExtensions ee; 0 when absent. */
static usz tlsct_ee_find(wired_span ee, u16 t) {
  for (usz off = 6; off + 4 <= ee.n; off += 4 + be_get_be16(ee.p + off + 2)) {
    if (be_get_be16(ee.p + off) == t) {
      return off;
    }
  }
  return 0;
}

/* RFC 6066 3: the server_name a server echoes in EncryptedExtensions is
 * empty; OpenSSL's EE with a non-empty one is refused. */
static void test_tlsc_ee_sni_nonempty(void) {
  static const u8 sni[5] = {0, 0, 0, 1, 0};
  u8              ee[512];
  wired_span      cap;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  cap = tlsct_msg(tlsct_msgs, 0);
  CHECK(cap.n + 5 <= sizeof(ee));
  CHECK(tlsct_ee_run(cap.p, cap.n) == TLSC_HANDSHAKE);
  CHECK(tlsct_ee_find(cap, 0) == 0); /* the capture echoes no server_name */
  bytes_memcpy(ee, cap.p, cap.n);
  bytes_memcpy(ee + cap.n, sni, 5);
  be_put_be16(ee + 4, (u16)(be_get_be16(ee + 4) + 5));
  be_put_be32(ee, be_get_be32(ee) + 5);
  CHECK(tlsct_ee_run(ee, cap.n + 5) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 50)); /* RFC 9846 4.3: trailing data */
}

/* RFC 9846 5.1: no other record type inside a split handshake message. */
static void test_tlsc_split_msg_interleave(void) {
  static const u8 nst[8] = {4, 0, 0, 4, 0, 0, 0, 0};
  static const u8 hf[2]  = {2, 40};
  static const u8 x[1]   = {'x'};
  static const u8 ccs[6] = {TLSREC_CCS, 3, 3, 0, 1, 1};
  u8         types[3]    = {TLSREC_HANDSHAKE, TLSREC_APPDATA, TLSREC_HANDSHAKE};
  wired_span c[3]        = {
      wired_span_of(nst, 3), wired_span_of(x, 1), wired_span_of(nst + 3, 5)};
  wired_span ee;
  usz        n;
  CHECK(tlsct_after_open_n(types, c, 3, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10)); /* application data mid-message */
  /* RFC 9846 6.2: an authenticated alert there (close_notify, or a fatal
   * one) fails too, but is never answered with an alert */
  types[1] = TLSREC_ALERT, c[1] = wired_span_of(tlsct_cn, 2);
  CHECK(tlsct_after_open_n(types, c, 3, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_silent() && tlsct_c.wr_shut == 0);
  c[1] = wired_span_of(hf, 2);
  CHECK(tlsct_after_open_n(types, c, 3, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_silent());
  /* an unknown inner type mid-message keeps unexpected_message */
  types[1] = 99, c[1] = wired_span_of(x, 1);
  CHECK(tlsct_after_open_n(types, c, 3, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10));
  /* whole messages around them are fine */
  types[0] = TLSREC_APPDATA, c[0] = wired_span_of(x, 1);
  types[1] = TLSREC_HANDSHAKE, c[1] = wired_span_of(nst, 8);
  types[2] = TLSREC_ALERT, c[2] = wired_span_of(tlsct_cn, 2);
  CHECK(tlsct_after_open_n(types, c, 3, TLSCT_ALL) == TLSC_CLOSED);
  /* a middlebox CCS between two halves of EncryptedExtensions */
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  ee = tlsct_msg(tlsct_msgs, 0);
  n  = tlsct_reseal1(TLSREC_HANDSHAKE, wired_span_of(ee.p, 3));
  bytes_memcpy(tlsct_flight + n, ccs, 6);
  CHECK(tlsct_run(tlsct_flight, n + 6) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 10));
}

/* Messages skipped or cut short, and record-header limits. */
static void test_tlsc_missing_msgs(void) {
  static const u8 empty_list[8] = {11, 0, 0, 4, 0, 0, 0, 0};
  static const u8 big[5]        = {TLSREC_APPDATA, 3, 3, 0x41, 0x01};
  wired_span      m[3];
  u8              cv[512];
  wired_span      cvm;
  usz             n;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  m[0] = tlsct_msg(tlsct_msgs, 0);
  m[1] = tlsct_msg(tlsct_msgs, 1);
  m[2] = tlsct_msg(tlsct_msgs, 3); /* Finished right after Certificate */
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 3, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CV && tlsct_hs_alert(0, 10));
  m[1] = m[2]; /* Finished right after EncryptedExtensions */
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 2, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, 10));
  m[1] = wired_span_of(empty_list, 8);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 2, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, 50));
  /* RFC 9846 4.5.2: bytes after the CertificateVerify signature */
  cvm = tlsct_msg(tlsct_msgs, 2);
  bytes_memcpy(cv, cvm.p, cvm.n);
  cv[cvm.n] = 0;
  cv[3] += 1;
  m[0] = tlsct_msg(tlsct_msgs, 0);
  m[1] = tlsct_msg(tlsct_msgs, 1);
  m[2] = wired_span_of(cv, cvm.n + 1);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 3, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CV && tlsct_hs_alert(0, 50));
  /* a scheme the ClientHello did not offer (rsa_pkcs1_sha256) */
  cv[3] -= 1, cv[4] = 4, cv[5] = 1;
  m[2] = wired_span_of(cv, cvm.n);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 3, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR_CERT);
  CHECK(tlsct_hs_alert(0, 47)); /* RFC 9846 4.5.2: illegal_parameter */
  /* RFC 9846 5.2: a header declaring more than 2^14 + 256 */
  CHECK(tlsct_run(big, 5) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 22)); /* record_overflow */
}

/* tlsc_room is exactly TLSC_RX_CAP: two application records filling it
 * in one tlsc_take are both delivered. */
static void test_tlsc_rx_full_take(void) {
  static u8  big[TLSREC_PLAIN_MAX];
  u8         types[2] = {TLSREC_APPDATA, TLSREC_APPDATA};
  usz        tail     = TLSC_RX_CAP - (5 + TLSREC_PLAIN_MAX + 17) - 22;
  wired_span c[2]     = {
      wired_span_of(big, TLSREC_PLAIN_MAX), wired_span_of(big, tail)};
  CHECK(tlsct_after_open_n(types, c, 2, TLSC_RX_CAP) == TLSC_OPEN);
  CHECK(tlsct_ab.len == TLSREC_PLAIN_MAX + tail);
}

/* Leaf certificate entry idx of a Certificate message (DER view). */
static wired_span tlsct_cert_der(wired_span cert, usz idx) {
  usz off = 4 + 1 + 3;
  for (usz i = 0;; i++) {
    usz len =
        (usz)cert.p[off] << 16 | (usz)cert.p[off + 1] << 8 | cert.p[off + 2];
    if (i == idx) {
      return wired_span_of(cert.p + off + 3, len);
    }
    off += 3 + len + 2;
  }
}

/* A Certificate message of n DERs into out; its length. */
static usz tlsct_certmsg(const wired_span* der, usz n, u8* out) {
  usz off = 4 + 1 + 3;
  for (usz i = 0; i < n; i++) {
    out[off] = (u8)(der[i].n >> 16), out[off + 1] = (u8)(der[i].n >> 8);
    out[off + 2] = (u8)der[i].n;
    bytes_memcpy(out + off + 3, der[i].p, der[i].n);
    off += 3 + der[i].n;
    out[off] = 0, out[off + 1] = 0;
    off += 2;
  }
  out[0] = 11, out[1] = (u8)((off - 4) >> 16), out[2] = (u8)((off - 4) >> 8);
  out[3] = (u8)(off - 4), out[4] = 0;
  out[5] = (u8)((off - 8) >> 16), out[6] = (u8)((off - 8) >> 8);
  out[7] = (u8)(off - 8);
  return off;
}

/* A 10-certificate chain: only prefixes whose last certificate is issued
 * by a store name are validated (chain_tries). */
static void test_tlsc_unanchored_prefixes_skipped(void) {
  static u8  cm[8192];
  wired_span der[10], m[4];
  wired_span root2 = wired_span_of(tlsco_root2, sizeof(tlsco_root2));
  usz        n;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  der[0] = tlsct_cert_der(tlsct_msg(tlsct_msgs, 1), 0);
  for (usz i = 1; i < 10; i++) {
    der[i] = root2;
  }
  m[0] = tlsct_msg(tlsct_msgs, 0);
  m[1] = wired_span_of(cm, tlsct_certmsg(der, 10, cm));
  m[2] = tlsct_msg(tlsct_msgs, 2);
  m[3] = tlsct_msg(tlsct_msgs, 3);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 4, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR_CERT);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_c.chain_tries == 0);
  CHECK(tlsct_hs_alert(0, 42));
  /* [leaf, inter, root2 x 8]: just k = 2 is tried, and it validates */
  der[1] = tlsct_cert_der(tlsct_msg(tlsct_msgs, 1), 1);
  m[1]   = wired_span_of(cm, tlsct_certmsg(der, 10, cm));
  n      = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 4, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR_CERT);
  CHECK(tlsct_c.stage == TLSC_WAIT_CV && tlsct_c.chain_tries == 1);
  CHECK(tlsct_hs_alert(0, 51));
}

/* The server flight with Certificate message m1 in place of OpenSSL's,
 * resealed and run. */
static int tlsct_run_cert(wired_span m1) {
  wired_span m[4];
  usz        n;
  m[0] = tlsct_msg(tlsct_msgs, 0);
  m[1] = m1;
  m[2] = tlsct_msg(tlsct_msgs, 2);
  m[3] = tlsct_msg(tlsct_msgs, 3);
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 4, tlsct_mix)), TLSREC_PLAIN_MAX);
  return tlsct_run(tlsct_flight, n);
}

/* Certificate message cm (len) with a status_request entry extension
 * spliced over the empty extensions length at, run as the server flight. */
static int tlsct_run_entry_ext(const u8* cm, usz len, usz at) {
  static u8       cx[8192];
  static const u8 ext[6] = {0, 4, 0, 5, 0, 0};
  bytes_memcpy(cx, cm, at);
  bytes_memcpy(cx + at, ext, 6);
  bytes_memcpy(cx + at + 6, cm + at + 2, len - at - 2);
  be_put_be32(cx, be_get_be32(cx) + 4);         /* type 11 stays on top */
  be_put_be32(cx + 4, be_get_be32(cx + 4) + 4); /* empty context on top */
  return tlsct_run_cert(wired_span_of(cx, len + 4));
}

/* RFC 9846 4.5.1: entry extensions must answer the ClientHello, which
 * offers none; a status_request on OpenSSL's leaf, or on its intermediate,
 * is refused as a protocol error, not a certificate failure. */
static void test_tlsc_cert_entry_ext_refused(void) {
  static u8  cm[8192];
  wired_span der[2];
  usz        len, at;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  der[0] = tlsct_cert_der(tlsct_msg(tlsct_msgs, 1), 0);
  der[1] = tlsct_cert_der(tlsct_msg(tlsct_msgs, 1), 1);
  len    = tlsct_certmsg(der, 2, cm);
  CHECK(tlsct_run_cert(wired_span_of(cm, len)) != TLSC_ERR);
  at = 4 + 1 + 3 + 3 + der[0].n; /* the leaf's extensions length */
  CHECK(tlsct_run_entry_ext(cm, len, at) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, 110));
  at += 2 + 3 + der[1].n; /* the intermediate's extensions length */
  CHECK(tlsct_run_entry_ext(cm, len, at) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, 110));
}

/* RFC 9846 4.3: a type the SDK recognizes that may not appear in
 * EncryptedExtensions is illegal_parameter; any other type this client
 * did not offer is unsupported_extension, also early_data (42) and the
 * QUIC transport parameters (57), which 4.3 allows here. OpenSSL's
 * EncryptedExtensions with `tt tt 00 00` appended. */
static void test_tlsc_ee_misplaced_ext(void) {
  static const struct {
    u16 type;
    u8  alert;
  } rows[] = {{13, 47}, {41, 47}, {43, 47},  {44, 47},  {45, 47},
              {50, 47}, {51, 47}, {42, 110}, {57, 110}, {0xff01, 110}};
  u8         ee[512];
  wired_span cap;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  cap = tlsct_msg(tlsct_msgs, 0);
  CHECK(cap.n + 4 <= sizeof(ee));
  bytes_memcpy(ee, cap.p, cap.n);
  be_put_be16(ee + 4, (u16)(be_get_be16(ee + 4) + 4));
  be_put_be32(ee, be_get_be32(ee) + 4);
  be_put_be16(ee + cap.n + 2, 0);
  for (usz i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    be_put_be16(ee + cap.n, rows[i].type);
    CHECK(tlsct_ee_run(ee, cap.n + 4) == TLSC_ERR);
    CHECK(tlsct_hs_alert(0, rows[i].alert));
  }
}

/* RFC 9846 6.2 / 7.3: one row per alert and per key the abort is sent
 * under (plaintext before the ServerHello is accepted, then the client
 * handshake key, then the client application key). The other fixtures of
 * this file pin the alert of every remaining abort site next to its
 * state. */
static void test_tlsc_abort_alert_table(void) {
  static const u8 ext[4]  = {0xff, 0x01, 0x00, 0x00};
  static const u8 zero[1] = {0};
  static const u8 hs99[4] = {99, 0, 0, 0};
  static const u8 cr[7]   = {0x0d, 0, 0, 3, 0, 0, 0};
  static const u8 x[1]    = {'x'};
  static u8       rec[128];
  wired_obuf      rb    = {rec, sizeof(rec), 0};
  u8         sh[5 + 42] = {TLSREC_HANDSHAKE, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3};
  tlsrec_dir d;
  /* plaintext: protocol_version, illegal_parameter, decode_error,
   * unsupported_extension */
  CHECK(tlsct_run(sh, sizeof(sh)) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 70));
  bytes_memcpy(rec, tlsco_p256_srv, 95);
  rec[5 + 4 + 37] = 1; /* legacy_compression_method */
  CHECK(tlsct_run(rec, 95) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 47));
  CHECK(tlsct_sh_appended(wired_span_of(zero, 1), 1) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 50));
  CHECK(tlsct_sh_appended(wired_span_of(ext, 4), 0) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 110));
  /* the ClientHello (157 bytes) stays in out ahead of the alert */
  CHECK(tlsct_begin(
      wired_span_of(tlsco_root, sizeof(tlsco_root)), "nip05.test", TLSCT_NOW));
  CHECK(tlsct_feed(sh, sizeof(sh), TLSCT_ALL) == TLSC_ERR);
  CHECK(bytes_span_eq(
      wired_span_of(tlsct_out, sizeof(tlsco_ch)),
      wired_span_of(tlsco_ch, sizeof(tlsco_ch))));
  CHECK(tlsct_out_alert(sizeof(tlsco_ch), 0, 70));
  /* client handshake key: bad_certificate (an unknown root) */
  CHECK(tlsct_begin(
      wired_span_of(tlsco_root2, sizeof(tlsco_root2)), "nip05.test",
      TLSCT_NOW));
  CHECK(
      tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
      TLSC_ERR_CERT);
  CHECK(tlsct_hs_alert(sizeof(tlsco_ch), 42));
  /* client application key: an unknown handshake type, a post-handshake
   * CertificateRequest (4.7.2), an unknown inner content type */
  CHECK(tlsct_after_open(TLSREC_HANDSHAKE, wired_span_of(hs99, 4)) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10));
  CHECK(tlsct_after_open(TLSREC_HANDSHAKE, wired_span_of(cr, 7)) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10));
  CHECK(tlsct_after_open(99, wired_span_of(x, 1)) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10));
  /* a flipped tag: bad_record_mac */
  tlsct_ap("s ap traffic", &d);
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(x, 1), &rb) != 0);
  rec[rb.len - 1] ^= 1;
  CHECK(tlsct_run(tlsco_p256_srv, sizeof(tlsco_p256_srv)) == TLSC_OPEN);
  CHECK(tlsct_feed(rec, rb.len, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_alert(20));
  /* application data with no room in app: internal_error */
  rb.len = 0;
  tlsct_ap("s ap traffic", &d);
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(x, 1), &rb) != 0);
  CHECK(tlsct_run(tlsco_p256_srv, sizeof(tlsco_p256_srv)) == TLSC_OPEN);
  tlsct_ab.cap = 0;
  CHECK(tlsct_feed(rec, rb.len, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ap_alert(80));
}

/* Hand the client n bytes of p in one tlsc_take, final state or not. */
static int tlsct_take(const u8* p, usz n) {
  bytes_memcpy(tlsc_room(&tlsct_c).p, p, n);
  return tlsc_take(&tlsct_c, n, &tlsct_ob, &tlsct_ab);
}

/* RFC 9846 6.2: the peer's own fatal alert is not answered, and a
 * connection sends at most one alert however many bytes follow. */
static void test_tlsc_abort_alert_once(void) {
  static const u8 hf[2] = {2, 40};
  u8              junk[64];
  usz             m, n;
  bytes_memset(junk, 0xa5, sizeof(junk));
  CHECK(tlsct_after_open(TLSREC_ALERT, wired_span_of(hf, 2)) == TLSC_ERR);
  CHECK(tlsct_ap_silent() && tlsct_c.wr_shut == 0);
  CHECK(tlsct_take(junk, sizeof(junk)) == TLSC_ERR);
  CHECK(tlsct_ap_silent());
  /* a bad Finished, then more bytes: the one decrypt_error */
  m = tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  tlsct_msgs[m - 1] ^= 1;
  n = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(), wired_span_of(tlsct_msgs, m),
      TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
  CHECK(tlsct_ob.len == 24 && tlsct_c.wr_shut == 1);
  CHECK(tlsct_take(junk, sizeof(junk)) == TLSC_ERR);
  CHECK(tlsct_take(junk, 0) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 51));
}

/* An abort while out cannot hold the alert record (24 bytes protected, 7
 * in plaintext): the state is final, nothing is written, not a part of a
 * record either, and the write side is closed. One byte more and it
 * fits. */
static void test_tlsc_abort_alert_no_room(void) {
  static const u8 badlen[] = {8, 0, 0, 2, 0, 1};
  u8  sh[5 + 42]           = {TLSREC_HANDSHAKE, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3};
  usz n = tlsct_reseal1(TLSREC_HANDSHAKE, wired_span_of(badlen, 6));
  CHECK(tlsct_std());
  tlsct_ob.cap = 23;
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ob.len == 0 && tlsct_c.wr_shut == 1);
  CHECK(tlsct_take(badlen, 0) == TLSC_ERR && tlsct_ob.len == 0);
  CHECK(tlsct_std());
  tlsct_ob.cap = 24;
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_hs_alert(0, 50) && tlsct_c.wr_shut == 1);
  CHECK(tlsct_std());
  tlsct_ob.cap = 6;
  CHECK(tlsct_feed(sh, sizeof(sh), TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ob.len == 0 && tlsct_c.wr_shut == 1);
  CHECK(tlsct_std());
  tlsct_ob.cap = 7;
  CHECK(tlsct_feed(sh, sizeof(sh), TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 70));
}

/* ---- close_notify (RFC 9846 6.1) ---- */

/* The bytes tlsct_out[off..len) are exactly one 24-byte record that
 * opens under the client application key at sequence seq as an alert
 * {warning, close_notify} (clobbers tlsct_msgs). */
static int tlsct_out_close(usz off, u64 seq) {
  tlsrec_dir d;
  u8         type = 0;
  wired_span c    = {0};
  usz        n    = tlsct_ob.len - off;
  tlsct_ap("c ap traffic", &d);
  d.seq = seq;
  return n == 24 &&
         tlsrec_open(&d, wired_mspan_of(tlsct_out + off, n), &type, &c) &&
         type == TLSREC_ALERT && bytes_span_eq(c, wired_span_of(tlsct_cn, 2));
}

/* A fresh std client through the p256 handshake: 1 when it is open (out
 * then holds the client Finished). */
static int tlsct_opened(void) {
  return tlsct_run(tlsco_p256_srv, sizeof(tlsco_p256_srv)) == TLSC_OPEN;
}

/* RFC 9846 6.1: tlsc_close sends close_notify at level warning under the
 * current write key and leaves the read side alone. */
static void test_tlsc_close_sends_warning(void) {
  static const u8 x[1] = {'x'};
  usz             fin  = sizeof(tlsco_p256_cfin);
  CHECK(tlsct_opened());
  CHECK(tlsc_seal(&tlsct_c, wired_span_of(x, 1), &tlsct_ob) == 5 + 1 + 1 + 16);
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24);
  CHECK(tlsct_c.state == TLSC_OPEN && tlsct_c.wr_shut == 1);
  CHECK(tlsct_out_close(fin + 23, 1));
}

/* RFC 9846 6.1, on OpenSSL's own bytes: its close_notify is answered
 * with exactly one close_notify after the client Finished. */
static void test_tlsc_close_notify_answered(void) {
  CHECK(tlsct_opened());
  CHECK(
      tlsct_feed(tlsco_p256_post, sizeof(tlsco_p256_post), TLSCT_ALL) ==
      TLSC_CLOSED);
  CHECK(tlsct_ab.len > 1000);
  CHECK(bytes_span_eq(
      wired_span_of(tlsct_out, sizeof(tlsco_p256_cfin)),
      wired_span_of(tlsco_p256_cfin, sizeof(tlsco_p256_cfin))));
  CHECK(tlsct_out_close(sizeof(tlsco_p256_cfin), 0));
}

/* tlsc_close returns 0 and writes nothing, the row's precondition aside:
 * use after close and close outside TLSC_OPEN (Review Focus 4). */
static void test_tlsc_close_table(void) {
  static const u8 hf[2] = {2, 40};
  static const u8 x[1]  = {'x'};
  usz             fin   = sizeof(tlsco_p256_cfin);
  /* during the handshake (the ServerHello only) */
  CHECK(tlsct_run(tlsco_p256_srv, 95) == TLSC_HANDSHAKE);
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 0 && tlsct_ob.len == 0);
  CHECK(tlsct_c.wr_shut == 0);
  /* the server's close_notify in place of EncryptedExtensions, under the
   * handshake key: an error, and an alert is not answered (6.2) */
  CHECK(
      tlsct_run(
          tlsct_flight,
          tlsct_reseal1(TLSREC_ALERT, wired_span_of(tlsct_cn, 2))) == TLSC_ERR);
  CHECK(tlsct_ob.len == 0 && tlsct_c.wr_shut == 0);
  /* twice; and tlsc_seal after it */
  CHECK(tlsct_opened());
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24);
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 0 && tlsct_ob.len == fin + 24);
  CHECK(tlsc_seal(&tlsct_c, wired_span_of(x, 1), &tlsct_ob) == 0);
  CHECK(tlsct_ob.len == fin + 24);
  /* after the server's close_notify (answered already) */
  CHECK(
      tlsct_after_open(TLSREC_ALERT, wired_span_of(tlsct_cn, 2)) ==
      TLSC_CLOSED);
  CHECK(tlsct_ob.len == fin + 24);
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 0 && tlsct_ob.len == fin + 24);
  /* after an abort (the peer's fatal alert: nothing was sent) */
  CHECK(tlsct_after_open(TLSREC_ALERT, wired_span_of(hf, 2)) == TLSC_ERR);
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 0 && tlsct_ap_silent());
  /* the seal limit refuses the record: the write side stays open */
  CHECK(tlsct_opened());
  tlsct_c.wr.seq = TLSREC_SEAL_LIMIT;
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 0 && tlsct_ap_silent());
  CHECK(tlsct_c.wr_shut == 0);
  /* 23 bytes free, one short of the record; then 24 */
  CHECK(tlsct_opened());
  tlsct_ob.cap = fin + 23;
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 0 && tlsct_ap_silent());
  CHECK(tlsct_c.wr_shut == 0);
  tlsct_ob.cap = fin + 24;
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24 && tlsct_c.wr_shut == 1);
  CHECK(tlsct_out_close(fin, 0));
}

/* After tlsc_close the read side goes on (RFC 9846 6.1) and nothing more
 * is sent: no alert for an abort, no second close_notify (P1 / P2). */
static void test_tlsc_close_then_read(void) {
  static const u8  x[1] = {'x'};
  static u8        rec[128];
  const u8         t[2]  = {TLSREC_APPDATA, TLSREC_ALERT};
  const wired_span cs[2] = {wired_span_of(x, 1), wired_span_of(tlsct_cn, 2)};
  wired_obuf       rb    = {rec, sizeof(rec), 0};
  usz              fin   = sizeof(tlsco_p256_cfin);
  tlsrec_dir       d;
  /* a record that aborts (a flipped tag) */
  tlsct_ap("s ap traffic", &d);
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(x, 1), &rb) != 0);
  rec[rb.len - 1] ^= 1;
  CHECK(tlsct_opened());
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24);
  CHECK(tlsct_feed(rec, rb.len, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ob.len == fin + 24);
  /* the server's data, then its close_notify */
  rb.len = 0;
  tlsct_ap("s ap traffic", &d);
  for (usz i = 0; i < 2; i++) {
    CHECK(tlsrec_seal(&d, t[i], cs[i], &rb) != 0);
  }
  CHECK(tlsct_opened());
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24);
  CHECK(tlsct_feed(rec, rb.len, TLSCT_ALL) == TLSC_CLOSED);
  CHECK(tlsct_ab.len == 1 && tlsct_app[0] == 'x');
  CHECK(tlsct_ob.len == fin + 24 && tlsct_out_close(fin, 0));
}

/* The server's close_notify while out is one byte short of the answer:
 * the stream is closed all the same and nothing is written. */
static void test_tlsc_close_notify_no_room(void) {
  static u8  rec[64];
  wired_obuf rb = {rec, sizeof(rec), 0};
  tlsrec_dir d;
  tlsct_ap("s ap traffic", &d);
  CHECK(tlsrec_seal(&d, TLSREC_ALERT, wired_span_of(tlsct_cn, 2), &rb) != 0);
  CHECK(tlsct_opened());
  tlsct_ob.cap = tlsct_ob.len + 23;
  CHECK(tlsct_feed(rec, rb.len, TLSCT_ALL) == TLSC_CLOSED);
  CHECK(tlsct_ap_silent());
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 0 && tlsct_ap_silent());
}

/* RFC 9846 6.2: abort sites no other test fixes by value. */
static void test_tlsc_abort_rows_pinned(void) {
  static const u8 early[6]      = {TLSREC_APPDATA, 3, 3, 0, 1, 0};
  static const u8 badlist[8]    = {11, 0, 0, 4, 0, 0, 0, 5};
  static const u8 empty_list[8] = {11, 0, 0, 4, 0, 0, 0, 0};
  static const u8 x[1]          = {'x'};
  static const u8 caps[2]       = {24, 57};
  static u8       rec[64], sink[64];
  u8              seed[64]    = {0};
  u8              fin[4 + 33] = {20, 0, 0, 33};
  wired_span      m[4];
  wired_obuf      rb = {rec, sizeof(rec), 0}, sb = {sink, sizeof(sink), 0};
  wired_obuf      small = {tlsct_out, sizeof(tlsco_ch) - 1, 0};
  tlsrec_dir      d;
  usz             n, ee, body, sh;
  /* a protected record before any key: plaintext unexpected_message */
  CHECK(tlsct_run(early, 6) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 10));
  /* Certificate: a list longer than the message, and an empty list */
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  CHECK(tlsct_run_cert(wired_span_of(badlist, 8)) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, 50));
  CHECK(tlsct_run_cert(wired_span_of(empty_list, 8)) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, 50));
  /* a Finished of 33 bytes: decode_error */
  for (usz i = 0; i < 3; i++) {
    m[i] = tlsct_msg(tlsct_msgs, i);
  }
  m[3] = wired_span_of(fin, sizeof(fin));
  n    = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_mix, tlsct_cat(m, 4, tlsct_mix)), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_FIN && tlsct_hs_alert(0, 50));
  /* the client Finished (58 bytes) does not fit out but the alert does:
   * internal_error under the handshake key at sequence 0, no Finished */
  for (usz i = 0; i < 2; i++) {
    CHECK(tlsct_std());
    tlsct_ob.cap = caps[i];
    CHECK(
        tlsct_feed(tlsco_p256_srv, sizeof(tlsco_p256_srv), TLSCT_ALL) ==
        TLSC_ERR);
    CHECK(tlsct_c.stage == TLSC_WAIT_FIN && tlsct_hs_alert(0, 80));
  }
  /* ClientHello with no room: nothing written, no alert owed */
  CHECK(tlsct_std());
  CHECK(!tlsc_start_seeded(
      &tlsct_c,
      &(tlsc_cfg){
          &tlss_fixture_cs, wired_span_of((const u8*)"nip05.test", 10),
          TLSCT_NOW, wired_span_of(0, 0)},
      seed, &small));
  CHECK(tlsct_c.state == TLSC_ERR && tlsct_c.alert == TLSC_AL_NONE);
  CHECK(tlsc_take(&tlsct_c, 0, &small, &tlsct_ab) == TLSC_ERR);
  CHECK(small.len == 0);
  /* an abort after two tlsc_seal: the alert is sealed at sequence 2 */
  tlsct_ap("s ap traffic", &d);
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(x, 1), &rb) != 0);
  rec[rb.len - 1] ^= 1;
  CHECK(tlsct_opened());
  CHECK(tlsc_seal(&tlsct_c, wired_span_of(x, 1), &sb) == 23);
  CHECK(tlsc_seal(&tlsct_c, wired_span_of(x, 1), &sb) == 23);
  CHECK(tlsct_feed(rec, rb.len, TLSCT_ALL) == TLSC_ERR);
  tlsct_ap("c ap traffic", &d);
  d.seq = 2;
  CHECK(tlsct_out_alert(sizeof(tlsco_p256_cfin), &d, 20));
  /* a handshake fragment past the end of the reassembly buffer
   * (tlsc_frag_alert): the ServerHello (90 bytes) and EncryptedExtensions
   * stay in it, the Certificate is declared to fill the rest exactly (so
   * tlsc_msg_next accepts its length; a longer one is
   * test_tlsc_cert_split_across_records) and one byte more follows in
   * its last record: internal_error */
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  ee   = tlsct_msg(tlsct_msgs, 0).n;
  sh   = be_get_be16(tlsco_p256_srv + 3); /* the ServerHello record's body */
  body = TLSC_MSGBUF_CAP - sh - ee - 4;
  bytes_memset(tlsct_msgs + ee, 0, TLSC_MSGBUF_CAP - sh + 1 - ee);
  tlsct_msgs[ee]     = 11;
  tlsct_msgs[ee + 1] = (u8)(body >> 16);
  tlsct_msgs[ee + 2] = (u8)(body >> 8);
  tlsct_msgs[ee + 3] = (u8)body;
  n                  = tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(),
      wired_span_of(tlsct_msgs, TLSC_MSGBUF_CAP - sh + 1), TLSREC_PLAIN_MAX);
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
  CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, 80));
}

/* ---- KeyUpdate (RFC 9846 4.7.3, 7.2) ---- */

/* The server side of a std p256 connection after the handshake, derived
 * by the test: both application traffic secrets and their record keys.
 * sd seals what the server sends, cd opens what the client sent. */
static struct {
  u8         s[32], c[32];
  tlsrec_dir sd, cd;
} tlsct_kp;

static const u8 tlsct_ku0[5] = {24, 0, 0, 1, 0}; /* update_not_requested */

/* RFC 9846 7.2: secret becomes HKDF-Expand-Label(secret, "traffic upd",
 * "", 32), the test's own derivation, and d its record keys (7.3). */
static void tlsct_upd(u8 secret[32], tlsrec_dir* d) {
  static const hkdf_label l = {"traffic upd", 11, {0, 0}};
  u8                      next[32];
  CHECK(hkdf_expand_label(secret, &l, wired_mspan_of(next, 32)));
  bytes_memcpy(secret, next, 32);
  tlsrec_keys(d, secret);
}

/* A fresh std client through the p256 handshake, tlsct_kp at generation
 * 0: 1 when it is open (out then holds the client Finished). */
static int tlsct_ku_open(void) {
  tlsct_ap_secret("s ap traffic", tlsct_kp.s);
  tlsct_ap_secret("c ap traffic", tlsct_kp.c);
  tlsrec_keys(&tlsct_kp.sd, tlsct_kp.s);
  tlsrec_keys(&tlsct_kp.cd, tlsct_kp.c);
  return tlsct_opened();
}

/* One record of inner type type sealed under d, its last tag byte xored
 * with flip, in one tlsc_take; the state. */
static int tlsct_ku_rec_flip(
    tlsrec_dir* d, u8 type, wired_span content, u8 flip) {
  u8         rec[128];
  wired_obuf rb = {rec, sizeof(rec), 0};
  CHECK(tlsrec_seal(d, type, content, &rb) != 0);
  rec[rb.len - 1] ^= flip;
  return tlsct_take(rec, rb.len);
}

static int tlsct_ku_rec(tlsrec_dir* d, u8 type, wired_span content) {
  return tlsct_ku_rec_flip(d, type, content, 0);
}

/* Handshake bytes m[0..n) in one record under the server's current key. */
static int tlsct_ku_hs(const u8* m, usz n) {
  return tlsct_ku_rec(&tlsct_kp.sd, TLSREC_HANDSHAKE, wired_span_of(m, n));
}

/* The server sends KeyUpdate(req) and moves to its next sending key; the
 * client's state after the KeyUpdate. */
static int tlsct_ku(u8 req) {
  const u8 m[5] = {24, 0, 0, 1, req};
  int      st   = tlsct_ku_hs(m, 5);
  tlsct_upd(tlsct_kp.s, &tlsct_kp.sd);
  return st;
}

/* One byte under the server's current key is delivered. */
static int tlsct_ku_data(void) {
  static const u8 x[1] = {'x'};
  usz             at   = tlsct_ab.len;
  return tlsct_ku_rec(&tlsct_kp.sd, TLSREC_APPDATA, wired_span_of(x, 1)) ==
             TLSC_OPEN &&
         tlsct_ab.len == at + 1 && tlsct_app[at] == 'x';
}

/* tlsct_out[off..off+n) is one record that opens under d at its sequence
 * number as inner type type holding want (a copy is opened). */
static int tlsct_ku_out(
    tlsrec_dir* d, usz off, usz n, u8 type, wired_span want) {
  u8         rec[64];
  u8         t = 0;
  wired_span c = {0};
  if (n > sizeof(rec) || off + n > tlsct_ob.len) {
    return 0;
  }
  bytes_memcpy(rec, tlsct_out + off, n);
  return tlsrec_open(d, wired_mspan_of(rec, n), &t, &c) && t == type &&
         bytes_span_eq(c, want);
}

/* The 27 bytes at off are KeyUpdate(update_not_requested) under the
 * client's current key (P3: the old one); the test's copy of the client
 * key then moves on. */
static int tlsct_ku_answered(usz off) {
  int ok = tlsct_ku_out(
      &tlsct_kp.cd, off, 27, TLSREC_HANDSHAKE, wired_span_of(tlsct_ku0, 5));
  tlsct_upd(tlsct_kp.c, &tlsct_kp.cd);
  return ok;
}

static int tlsct_dir_key_eq(const tlsrec_dir* a, const tlsrec_dir* b) {
  return bytes_span_eq(wired_span_of(a->key, 16), wired_span_of(b->key, 16)) &&
         bytes_span_eq(wired_span_of(a->iv, 12), wired_span_of(b->iv, 12));
}

static int tlsct_dir_eq(const tlsrec_dir* a, const tlsrec_dir* b) {
  return tlsct_dir_key_eq(a, b) && a->seq == b->seq;
}

/* Rows 8-10b: a KeyUpdate that is refused, each alert by value. */
static void tlsct_ku_rows_refused(void) {
  static const struct {
    u8 m[6];
    u8 n, alert;
  } bad[3] = {
      {{24, 0, 0, 1, 2}, 5, 47},    /* row 8: request_update 2 */
      {{24, 0, 0, 2, 0, 0}, 6, 50}, /* row 9: a 2-byte body */
      {{24, 0, 0, 0}, 4, 50},       /* row 9b: an empty body */
  };
  static const u8 early[10] = {TLSREC_HANDSHAKE, 3, 3, 0, 5, 24, 0, 0, 1, 0};
  usz             fin       = sizeof(tlsco_p256_cfin);
  /* no generation N+1 key: the failure forgets both directions */
  for (usz i = 0; i < 3; i++) {
    CHECK(tlsct_ku_open());
    CHECK(tlsct_ku_hs(bad[i].m, bad[i].n) == TLSC_ERR);
    CHECK(tlsct_out_alert(fin, &tlsct_kp.cd, bad[i].alert));
    CHECK(tlsct_dirs_zero() && tlsct_c.wr_epoch == 0);
  }
  /* row 10: in place of EncryptedExtensions .. Finished (L3346-3349) */
  for (usz k = 0; k < 4; k++) {
    wired_span m[4];
    usz        n;
    tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
    for (usz i = 0; i < k; i++) {
      m[i] = tlsct_msg(tlsct_msgs, i);
    }
    m[k] = wired_span_of(tlsct_ku0, 5);
    n    = tlsct_reseal(
        tlsco_p256_srv, tlsct_ch(),
        wired_span_of(tlsct_mix, tlsct_cat(m, k + 1, tlsct_mix)),
        TLSREC_PLAIN_MAX);
    CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR);
    CHECK(tlsct_c.stage == TLSC_WAIT_EE + k && tlsct_hs_alert(0, 10));
  }
  /* row 10b: in place of the ServerHello, in plaintext */
  CHECK(tlsct_run(early, 10) == TLSC_ERR);
  CHECK(tlsct_out_alert(0, 0, 10));
}

/* Rows 11, 16, 17: after a NewSessionTicket; and final states absorb. */
static void tlsct_ku_rows_final(void) {
  static const u8 nst_ku[10] = {4, 0, 0, 1, 0, 24, 0, 0, 1, 0};
  static const u8 hf[2]      = {2, 40};
  const struct {
    wired_span alert;
    int        state;
  } end[2] = {
      {wired_span_of(tlsct_cn, 2), TLSC_CLOSED}, /* row 16 */
      {wired_span_of(hf, 2), TLSC_ERR},          /* row 17 */
  };
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku_hs(nst_ku, 10) == TLSC_OPEN);
  tlsct_upd(tlsct_kp.s, &tlsct_kp.sd);
  CHECK(tlsct_ku_data()); /* s_ap_1 at sequence 0: advanced exactly once */
  for (usz i = 0; i < 2; i++) {
    tlsrec_dir rd, wr;
    usz        len;
    CHECK(tlsct_ku_open());
    CHECK(
        tlsct_ku_rec(&tlsct_kp.sd, TLSREC_ALERT, end[i].alert) == end[i].state);
    rd  = tlsct_c.rd;
    wr  = tlsct_c.wr;
    len = tlsct_ob.len;
    CHECK(tlsct_ku(1) == end[i].state && tlsct_ob.len == len);
    CHECK(tlsct_dir_eq(&rd, &tlsct_c.rd) && tlsct_dir_eq(&wr, &tlsct_c.wr));
  }
}

/* RFC 9846 4.7.3: the transition table of a received KeyUpdate; every
 * key is the test's own derivation (7.2), every record opened by value. */
static void test_tlsc_ku_table(void) {
  static const u8 x[1]  = {'x'};
  static const u8 uc[2] = {1, 90};
  wired_span      xs    = wired_span_of(x, 1);
  wired_span      cn    = wired_span_of(tlsct_cn, 2);
  usz             fin   = sizeof(tlsco_p256_cfin);
  tlsrec_dir      old;
  /* row 1: update_not_requested -- nothing out, the read key moves */
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku(0) == TLSC_OPEN && tlsct_ob.len == fin);
  CHECK(tlsct_c.wr_epoch == 0 && tlsct_ku_data());
  CHECK(tlsct_ku_open());
  old     = tlsct_kp.sd;
  old.seq = 1; /* s_ap_0, where the server's next record would have been */
  CHECK(tlsct_ku(0) == TLSC_OPEN);
  CHECK(tlsct_ku_rec(&old, TLSREC_APPDATA, xs) == TLSC_ERR);
  CHECK(tlsct_ab.len == 0 && tlsct_out_alert(fin, &tlsct_kp.cd, 20));
  /* row 2: update_requested -- answered under c_ap_0, then c_ap_1 */
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ob.len == fin + 27);
  CHECK(tlsct_ku_answered(fin) && tlsct_c.wr_epoch == 1);
  CHECK(tlsc_seal(&tlsct_c, xs, &tlsct_ob) == 23);
  CHECK(tlsct_kp.cd.seq == 0);
  CHECK(tlsct_ku_out(&tlsct_kp.cd, fin + 27, 23, TLSREC_APPDATA, xs));
  CHECK(tlsct_ku_data());
  /* ...tlsc_close after it: close_notify under c_ap_1, not c_ap_0 */
  CHECK(tlsct_ku_open());
  old     = tlsct_kp.cd;
  old.seq = 1;
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ku_answered(fin));
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24 && tlsct_ob.len == fin + 51);
  CHECK(!tlsct_ku_out(&old, fin + 27, 24, TLSREC_ALERT, cn));
  CHECK(tlsct_ku_out(&tlsct_kp.cd, fin + 27, 24, TLSREC_ALERT, cn));
  /* ...an abort after it (a flipped tag): the alert under c_ap_1 */
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ku_answered(fin));
  CHECK(tlsct_ku_rec_flip(&tlsct_kp.sd, TLSREC_APPDATA, xs, 1) == TLSC_ERR);
  CHECK(tlsct_out_alert(fin + 27, &tlsct_kp.cd, 20));
  /* row 3: two requests, the second answer under c_ap_1 */
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ku(1) == TLSC_OPEN);
  CHECK(tlsct_ob.len == fin + 54);
  CHECK(tlsct_ku_answered(fin) && tlsct_ku_answered(fin + 27));
  CHECK(tlsct_c.wr_epoch == 2);
  /* row 4: three updates, data under s_ap_3 */
  CHECK(tlsct_ku_open());
  for (usz i = 0; i < 3; i++) {
    CHECK(tlsct_ku(0) == TLSC_OPEN);
  }
  CHECK(tlsct_ku_data() && tlsct_ob.len == fin);
  /* row 5: the write side is shut -- the read key moves, no answer */
  CHECK(tlsct_ku_open());
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24);
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ob.len == fin + 24);
  CHECK(tlsct_ku_data() && tlsct_c.wr_epoch == 0);
  /* row 6: one below 2^48-1 the request is still answered... */
  CHECK(tlsct_ku_open());
  tlsct_c.wr_epoch = TLSC_KU_MAX - 1;
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ob.len == fin + 27);
  CHECK(tlsct_ku_answered(fin) && tlsct_c.wr_epoch == TLSC_KU_MAX);
  /* ...at 2^48-1 it is ignored (L3401-3408) */
  CHECK(tlsct_ku_open());
  tlsct_c.wr_epoch = TLSC_KU_MAX;
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ob.len == fin);
  CHECK(tlsct_c.wr_epoch == TLSC_KU_MAX && tlsct_ku_data());
  CHECK(tlsc_seal(&tlsct_c, xs, &tlsct_ob) == 23);
  CHECK(tlsct_ku_out(&tlsct_kp.cd, fin, 23, TLSREC_APPDATA, xs));
  /* row 7: user_canceled, KeyUpdate, close_notify under s_ap_1 */
  CHECK(tlsct_ku_open());
  CHECK(
      tlsct_ku_rec(&tlsct_kp.sd, TLSREC_ALERT, wired_span_of(uc, 2)) ==
      TLSC_OPEN);
  CHECK(tlsct_ku(0) == TLSC_OPEN && tlsct_ob.len == fin);
  CHECK(tlsct_ku_rec(&tlsct_kp.sd, TLSREC_ALERT, cn) == TLSC_CLOSED);
  CHECK(tlsct_ob.len == fin + 24);
  CHECK(tlsct_ku_out(&tlsct_kp.cd, fin, 24, TLSREC_ALERT, cn));
  /* row 7b: user_canceled, then a request */
  CHECK(tlsct_ku_open());
  CHECK(
      tlsct_ku_rec(&tlsct_kp.sd, TLSREC_ALERT, wired_span_of(uc, 2)) ==
      TLSC_OPEN);
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ob.len == fin + 27);
  CHECK(tlsct_ku_answered(fin));
  tlsct_ku_rows_refused();
  tlsct_ku_rows_final();
}

/* RFC 9846 5.1: a KeyUpdate must end its record (Review Focus 5); a
 * refused one installs no next read key (the failure forgets both
 * directions). */
static void test_tlsc_ku_boundary(void) {
  static const u8 ku_nst[10] = {24, 0, 0, 1, 0, 4, 0, 0, 1, 0};
  static const u8 x[1]       = {'x'};
  usz             fin        = sizeof(tlsco_p256_cfin);
  /* row 12: a NewSessionTicket behind it in the same record */
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku_hs(ku_nst, 10) == TLSC_ERR);
  CHECK(tlsct_dirs_zero());
  CHECK(tlsct_out_alert(fin, &tlsct_kp.cd, 10));
  /* row 13: split across two records */
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku_hs(tlsct_ku0, 2) == TLSC_OPEN);
  CHECK(tlsct_ku_hs(tlsct_ku0 + 2, 3) == TLSC_OPEN);
  tlsct_upd(tlsct_kp.s, &tlsct_kp.sd);
  CHECK(tlsct_ku_data() && tlsct_ob.len == fin);
  /* ...with application data between the halves */
  CHECK(tlsct_ku_open());
  CHECK(tlsct_ku_hs(tlsct_ku0, 2) == TLSC_OPEN);
  CHECK(
      tlsct_ku_rec(&tlsct_kp.sd, TLSREC_APPDATA, wired_span_of(x, 1)) ==
      TLSC_ERR);
  CHECK(tlsct_ab.len == 0 && tlsct_dirs_zero());
  CHECK(tlsct_out_alert(fin, &tlsct_kp.cd, 10));
}

/* Review Focus 1: an update_requested whose 27-byte answer does not fit
 * out fails the connection and writes no part of it; the 24-byte
 * internal_error follows only if it fits, under the key that did not
 * advance. */
static void test_tlsc_ku_out_full(void) {
  usz fin = sizeof(tlsco_p256_cfin);
  /* 27 bytes free: answered */
  CHECK(tlsct_ku_open());
  tlsct_ob.cap = fin + 27;
  CHECK(tlsct_ku(1) == TLSC_OPEN && tlsct_ku_answered(fin));
  /* row 14a: 26 bytes free */
  CHECK(tlsct_ku_open());
  tlsct_ob.cap = fin + 26;
  CHECK(tlsct_ku(1) == TLSC_ERR && tlsct_ob.len == fin + 24);
  CHECK(tlsct_out_alert(fin, &tlsct_kp.cd, 80) && tlsct_c.wr_epoch == 0);
  /* row 14b: 23 bytes free */
  CHECK(tlsct_ku_open());
  tlsct_ob.cap = fin + 23;
  CHECK(tlsct_ku(1) == TLSC_ERR && tlsct_ob.len == fin);
  CHECK(tlsct_c.wr_shut == 1 && tlsct_c.wr_epoch == 0);
  /* row 15: the seal limit refuses the answer and the alert */
  CHECK(tlsct_ku_open());
  tlsct_c.wr.seq = TLSREC_SEAL_LIMIT;
  CHECK(tlsct_ku(1) == TLSC_ERR && tlsct_ob.len == fin);
  CHECK(tlsct_c.wr_epoch == 0);
}

/* ---- CertificateRequest (RFC 9846 4.4.2, 4.5.1.2) ---- */

/* The private key of the p256 trace's leaf (tasks/i341-tls/pki/
 * leaf256.key, a throwaway test PKI): a CertificateRequest changes the
 * transcript, so the test signs the CertificateVerify again.
 * Re-running the PKI generator (tasks/i341-tls/gen.sh) makes a new
 * leaf: update this key and the p256 trace together. */
static const u8 tlsct_leaf_key[32] = {
    0x65, 0x95, 0x02, 0x24, 0x1d, 0xb5, 0x93, 0x89, 0x5b, 0x76, 0x76,
    0x50, 0x86, 0x97, 0x8a, 0xb2, 0xee, 0xed, 0x0e, 0x4f, 0xb9, 0xe9,
    0xd2, 0xae, 0x0c, 0xf3, 0x05, 0x51, 0xbb, 0x14, 0x4a, 0x76};

/* context length 0; extensions<8>: signature_algorithms (13) with the
 * list {ecdsa_secp256r1_sha256} (RFC 9846 4.3.3) */
static const u8 tlsct_cr_sig[15]  = {13, 0, 0, 11, 0, 0, 8, 0,
                                     13, 0, 4, 0,  2, 4, 3};
static const u8 tlsct_cr_empty[7] = {13, 0, 0, 3, 0, 0, 0};
/* the client's answer: empty context, empty certificate_list */
static const u8 tlsct_ccert[8] = {11, 0, 0, 4, 0, 0, 0, 0};

/* The server side of the last tlsct_cr_flight: the handshake secrets
 * and the transcript ClientHello..server Finished. */
static struct {
  tlsct_srv  s;
  transcript tr;
} tlsct_crs;

/* The std p256 ServerHello, then pre[0..n) (EncryptedExtensions through
 * Certificate, as the caller arranged them), a CertificateVerify signed
 * over that transcript and the server Finished over it, re-sealed into
 * tlsct_flight; its length. pre must not view tlsct_mix. */
static usz tlsct_cr_flight(const wired_span* pre, usz n) {
  u8  h[32], fin[36] = {20, 0, 0, 32};
  usz len = tlsct_cat(pre, n, tlsct_mix), cv = 0;
  tlsct_keys(&tlsct_crs.s, tlsco_p256_srv, tlsct_ch());
  tlsct_crs.tr = tlsct_crs.s.tr;
  transcript_add(&tlsct_crs.tr, tlsct_mix, len);
  transcript_hash(&tlsct_crs.tr, h);
  CHECK(cvecdsa_build(
      tlsct_leaf_key, wired_span_of(h, 32), tlsct_mix + len,
      sizeof(tlsct_mix) - len, &cv));
  transcript_add(&tlsct_crs.tr, tlsct_mix + len, cv);
  len += cv;
  transcript_hash(&tlsct_crs.tr, h);
  tls_finished_verify_data(tlsct_crs.s.s_hs, h, fin + 4);
  bytes_memcpy(tlsct_mix + len, fin, 36);
  transcript_add(&tlsct_crs.tr, fin, 36);
  return tlsct_reseal(
      tlsco_p256_srv, tlsct_ch(), wired_span_of(tlsct_mix, len + 36),
      TLSREC_PLAIN_MAX);
}

/* EncryptedExtensions, cr, Certificate, ...: the flight length. */
static usz tlsct_cr_std(wired_span cr) {
  wired_span m[3];
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  m[0] = tlsct_msg(tlsct_msgs, 0);
  m[1] = cr;
  m[2] = tlsct_msg(tlsct_msgs, 1);
  return tlsct_cr_flight(m, 3);
}

/* RFC 9846 4.5.1.2: the answer is an empty Certificate in its own
 * record, then the Finished over the transcript that includes both the
 * request and the answer (4.5.3); the application secrets stop at the
 * server Finished (7.1). */
static void test_tlsc_certreq_anonymous(void) {
  static const u8 x[1] = {'x'};
  static u8       rec[64];
  wired_obuf      rb = {rec, sizeof(rec), 0};
  usz n = tlsct_cr_std(wired_span_of(tlsct_cr_sig, sizeof(tlsct_cr_sig)));
  u8  h[32], secret[32], vd[32], type = 0;
  wired_span c  = {0};
  transcript tr = {0};
  tlsrec_dir d;
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_OPEN);
  CHECK(tlsct_ob.len == 30 + 58 && tlsct_c.cert_req == 1);
  tlsct_secret(tlsct_crs.s.hs, "c hs traffic", &tlsct_crs.s.tr, secret);
  tlsrec_keys(&d, secret);
  CHECK(tlsrec_open(&d, wired_mspan_of(tlsct_out, 30), &type, &c));
  CHECK(type == TLSREC_HANDSHAKE);
  CHECK(bytes_span_eq(c, wired_span_of(tlsct_ccert, 8)));
  CHECK(tlsrec_open(&d, wired_mspan_of(tlsct_out + 30, 58), &type, &c));
  tr = tlsct_crs.tr;
  transcript_add(&tr, tlsct_ccert, 8);
  transcript_hash(&tr, h);
  tls_finished_verify_data(secret, h, vd);
  CHECK(
      type == TLSREC_HANDSHAKE && c.n == 36 && c.p[0] == 20 &&
      bytes_span_eq(wired_span_of(c.p + 4, 32), wired_span_of(vd, 32)));
  /* a server record under "s ap traffic" over CH..server Finished */
  tls_master_secret(tlsct_crs.s.hs, h);
  tlsct_secret(h, "s ap traffic", &tlsct_crs.tr, secret);
  tlsrec_keys(&d, secret);
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(x, 1), &rb) != 0);
  CHECK(tlsct_feed(rec, rb.len, TLSCT_ALL) == TLSC_OPEN);
  CHECK(tlsct_ab.len == 1 && tlsct_app[0] == 'x');
  /* a client record opens under "c ap traffic" over the same transcript:
   * the client Certificate and Finished are not in it (7.1) */
  tlsct_secret(h, "c ap traffic", &tlsct_crs.tr, secret);
  tlsrec_keys(&d, secret);
  CHECK(tlsc_seal(&tlsct_c, wired_span_of(x, 1), &tlsct_ob) == 23);
  CHECK(tlsrec_open(&d, wired_mspan_of(tlsct_out + 88, 23), &type, &c));
  CHECK(type == TLSREC_APPDATA && bytes_span_eq(c, wired_span_of(x, 1)));
}

/* RFC 9846 4.4.2 / B.3.2 (9846-152): extensions<0..2^16-1> may be
 * empty. */
static void test_tlsc_certreq_empty_exts(void) {
  usz n = tlsct_cr_std(wired_span_of(tlsct_cr_empty, sizeof(tlsct_cr_empty)));
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_OPEN);
  CHECK(tlsct_ob.len == 30 + 58);
}

/* The flight pre[0..n) is refused at stage with one alert under the
 * client handshake key. */
static int tlsct_cr_refused(const wired_span* pre, usz n, u8 stage, u8 alert) {
  usz len = tlsct_cr_flight(pre, n);
  return tlsct_run(tlsct_flight, len) == TLSC_ERR && tlsct_c.stage == stage &&
         tlsct_hs_alert(0, alert);
}

static void test_tlsc_certreq_refused(void) {
  static const u8 ctx1[8]    = {13, 0, 0, 4, 1, 0xaa, 0, 0};
  static const u8 ctxover[5] = {13, 0, 0, 1, 5};
  static const u8 ctxlong[8] = {13, 0, 0, 4, 2, 0xaa, 0, 0};
  /* key_share (51), then three bytes of an extension header */
  static const u8 bad_both[14] = {13, 0, 0, 10, 0, 0, 7, 0, 51, 0, 0, 0, 13, 0};
  static const u8 nobody[4]    = {13, 0, 0, 0};
  static const u8 nolen[6]     = {13, 0, 0, 2, 0, 0};
  static const u8 past[7]      = {13, 0, 0, 3, 0, 0, 1};
  static const u8 short_by[8]  = {13, 0, 0, 4, 0, 0, 0, 0};
  static const u8 hdr3[10]     = {13, 0, 0, 6, 0, 0, 3, 0, 13, 0};
  static const u8 overrun[11]  = {13, 0, 0, 7, 0, 0, 4, 0, 13, 0, 1};
  static const struct {
    wired_span cr;
    u8         alert;
  } bad[] = {
      {{ctx1, 8}, 47},    /* a certificate_request_context in the handshake */
      {{ctxover, 5}, 50}, /* a context overrunning the body (Section 6) */
      /* a 2-byte context leaving one byte for the extensions length */
      {{ctxlong, 8}, 50},
      {{nobody, 4}, 50},
      {{nolen, 6}, 50},
      {{past, 7}, 50},      /* extensions length one past the body */
      {{short_by, 8}, 50},  /* ...and one short of it */
      {{hdr3, 10}, 50},     /* three bytes of an extension header */
      {{overrun, 11}, 50},  /* an extension overrunning the block */
      {{bad_both, 14}, 50}, /* unparseable wins over a misplaced type */
  };
  wired_span cr = wired_span_of(tlsct_cr_empty, sizeof(tlsct_cr_empty));
  wired_span m[4];
  wired_span ee, cert;
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  ee   = tlsct_msg(tlsct_msgs, 0);
  cert = tlsct_msg(tlsct_msgs, 1);
  for (usz i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    m[0] = ee;
    m[1] = bad[i].cr;
    m[2] = cert;
    CHECK(tlsct_cr_refused(m, 3, TLSC_WAIT_CERT, bad[i].alert));
    CHECK(tlsct_c.cert_req == 0);
  }
  /* two CertificateRequests */
  m[0] = ee;
  m[1] = cr;
  m[2] = cr;
  m[3] = cert;
  CHECK(tlsct_cr_refused(m, 4, TLSC_WAIT_CERT, 10));
  /* after the Certificate */
  m[1] = cert;
  CHECK(tlsct_cr_refused(m, 3, TLSC_WAIT_CV, 10));
  /* before EncryptedExtensions */
  m[0] = cr;
  m[1] = ee;
  m[2] = cert;
  CHECK(tlsct_cr_refused(m, 3, TLSC_WAIT_EE, 10));
}

/* RFC 9846 4.3 (Table 1): a type the SDK recognizes that the table does
 * not list for CertificateRequest is illegal_parameter; the recognized
 * ones it lists (server_name, signature_algorithms,
 * signature_algorithms_cert) and unknown types are accepted unread.
 * `0d 00 00 07 00 00 04 tt tt 00 00`. */
static void test_tlsc_certreq_ext_types(void) {
  static const struct {
    u16 type;
    u8  alert; /* 0: accepted */
  } rows[]          = {{51, 47}, {43, 47}, {41, 47}, {10, 47}, {16, 47},
                       {42, 47}, {44, 47}, {45, 47}, {57, 47}, {0xfe00, 0},
                       {13, 0},  {0, 0},   {50, 0}};
  u8         cr[11] = {13, 0, 0, 7, 0, 0, 4, 0, 0, 0, 0};
  wired_span m[3];
  tlsct_msgs_of(tlsco_p256_srv, sizeof(tlsco_p256_srv), tlsct_msgs);
  m[0] = tlsct_msg(tlsct_msgs, 0);
  m[1] = wired_span_of(cr, 11);
  m[2] = tlsct_msg(tlsct_msgs, 1);
  for (usz i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    usz n;
    be_put_be16(cr + 7, rows[i].type);
    n = tlsct_cr_flight(m, 3);
    if (rows[i].alert == 0) {
      CHECK(tlsct_run(tlsct_flight, n) == TLSC_OPEN && tlsct_c.cert_req == 1);
      continue;
    }
    CHECK(tlsct_run(tlsct_flight, n) == TLSC_ERR && tlsct_c.cert_req == 0);
    CHECK(tlsct_c.stage == TLSC_WAIT_CERT && tlsct_hs_alert(0, rows[i].alert));
  }
}

/* The client flight (Certificate 30 + Finished 58) is written whole or
 * not at all: 87 bytes free hold the Certificate but not the flight, so
 * only the internal_error alert goes out, at sequence 0. */
static void test_tlsc_certreq_flight_no_room(void) {
  usz n = tlsct_cr_std(wired_span_of(tlsct_cr_sig, sizeof(tlsct_cr_sig)));
  CHECK(tlsct_std());
  tlsct_ob.cap = 87;
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_ob.len == 24 && tlsct_hs_alert(0, 80));
  CHECK(tlsct_c.stage == TLSC_WAIT_FIN);
  CHECK(tlsct_std());
  tlsct_ob.cap = 88;
  CHECK(tlsct_feed(tlsct_flight, n, TLSCT_ALL) == TLSC_OPEN);
  CHECK(tlsct_ob.len == 88);
}

/* RFC 9846 4.7.2: post_handshake_auth is never offered, so a
 * CertificateRequest after the handshake is unexpected_message. */
static void test_tlsc_certreq_post_handshake(void) {
  CHECK(
      tlsct_after_open(
          TLSREC_HANDSHAKE,
          wired_span_of(tlsct_cr_empty, sizeof(tlsct_cr_empty))) == TLSC_ERR);
  CHECK(tlsct_ap_alert(10));
}

/* ---- OpenSSL traces of tlsc_openssl_golden_post.h: the client's bytes
 * are the ones a live OpenSSL 3.0.13 decoded ---- */

/* RFC 9846 4.4.2, 4.5.1.2: OpenSSL's `-verify 1` flight draws the empty
 * Certificate and the Finished it accepted. Then 9846-152 on a rewritten
 * capture: OpenSSL's CertificateRequest with its extensions block
 * emptied, in the p256 flight signed and sealed again. */
static void test_tlsc_openssl_certreq(void) {
  u8         cr[7] = {0};
  wired_span m;
  usz        n;
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsco_cr_srv, sizeof(tlsco_cr_srv), TLSCT_ALL) == TLSC_OPEN);
  CHECK(tlsct_sent(tlsco_cr_cflight, 88));
  tlsct_msgs_of(tlsco_cr_srv, sizeof(tlsco_cr_srv), tlsct_msgs2);
  m = tlsct_msg(tlsct_msgs2, 1);
  /* CertificateRequest, empty context, a non-empty extensions block */
  CHECK(m.n > 7 && m.p[0] == 13 && m.p[4] == 0);
  CHECK(be_get_be16(m.p + 5) == m.n - 7);
  bytes_memcpy(cr, m.p, 5);
  cr[3] = 3; /* context length, extensions length 0 */
  n     = tlsct_cr_std(wired_span_of(cr, 7));
  CHECK(tlsct_run(tlsct_flight, n) == TLSC_OPEN);
  CHECK(tlsct_ob.len == 30 + 58 && tlsct_c.cert_req == 1);
}

/* RFC 9846 4.7.3, 6.1: OpenSSL's KeyUpdate (update_requested) is
 * followed ("pong\n" opens under the next server key) and answered; the
 * answer, and "ping2\n" and the close_notify sealed under the next
 * client key, are the records OpenSSL decoded. */
static void test_tlsc_openssl_keyupdate(void) {
  usz at;
  CHECK(tlsct_std());
  CHECK(tlsct_feed(tlsco_ku_srv, sizeof(tlsco_ku_srv), TLSCT_ALL) == TLSC_OPEN);
  tlsct_ob.len = 0;
  CHECK(tlsc_seal(&tlsct_c, wired_span_of((const u8*)"ping\n", 5), &tlsct_ob));
  at = tlsct_ob.len;
  CHECK(
      tlsct_feed(tlsco_ku_post, sizeof(tlsco_ku_post), TLSCT_ALL) == TLSC_OPEN);
  CHECK(bytes_span_eq(
      wired_span_of(tlsct_out + at, tlsct_ob.len - at),
      wired_span_of(tlsco_ku_cku, sizeof(tlsco_ku_cku))));
  CHECK(bytes_span_eq(
      wired_span_of(tlsct_app, tlsct_ab.len),
      wired_span_of((const u8*)"pong\n", 5)));
  at = tlsct_ob.len;
  CHECK(tlsc_seal(&tlsct_c, wired_span_of((const u8*)"ping2\n", 6), &tlsct_ob));
  CHECK(bytes_span_eq(
      wired_span_of(tlsct_out + at, tlsct_ob.len - at),
      wired_span_of(tlsco_ku_cdata2, sizeof(tlsco_ku_cdata2))));
  CHECK(tlsc_close(&tlsct_c, &tlsct_ob) == 24);
  CHECK(bytes_span_eq(
      wired_span_of(tlsct_out + tlsct_ob.len - 24, 24),
      wired_span_of(tlsco_ku_cclose, sizeof(tlsco_ku_cclose))));
}

/* RFC 9846 6.2: with i341-root2 as the only anchor OpenSSL's flight is
 * refused; the protected alert is the record OpenSSL logged as fatal
 * bad_certificate. */
static void test_tlsc_openssl_bad_certificate(void) {
  CHECK(tlsct_begin(
      wired_span_of(tlsco_root2, sizeof(tlsco_root2)), "nip05.test",
      TLSCT_NOW));
  tlsct_ob.len = 0;
  CHECK(
      tlsct_feed(tlsco_badca_srv, sizeof(tlsco_badca_srv), TLSCT_ALL) ==
      TLSC_ERR_CERT);
  CHECK(tlsct_sent(tlsco_badca_calert, sizeof(tlsco_badca_calert)));
}

/* RFC 9846 6.2: a HelloRetryRequest draws a plaintext alert. The server
 * input is a substituted capture (the precedent is
 * test_tlsc_sh_9846_checks): the HelloRetryRequest record of an OpenSSL
 * `-stateless` run, fed in place of a live server's ServerHello. The 7
 * alert bytes are the ones that live OpenSSL logged as fatal
 * illegal_parameter. */
static void test_tlsc_openssl_hrr(void) {
  static const u8 alert[7] = {0x15, 3, 3, 0, 2, 2, 47};
  CHECK(tlsct_std());
  CHECK(
      tlsct_feed(tlsco_hrr_srv, sizeof(tlsco_hrr_srv), TLSCT_ALL) == TLSC_ERR);
  CHECK(tlsct_sent(tlsco_hrr_calert, sizeof(tlsco_hrr_calert)));
  CHECK(tlsct_sent(alert, 7));
}

void test_tlsc(void) {
  test_tlsc_openssl_trace();
  test_tlsc_hs_secrets_wiped_on_open();
  test_tlsc_nst_ignored();
  test_tlsc_cv_p384();
  test_tlsc_no_alpn_accepted();
  test_tlsc_extra_cross_cert_tail();
  test_tlsc_untrusted_root();
  test_tlsc_expired();
  test_tlsc_hostname_mismatch();
  test_tlsc_bad_finished();
  test_tlsc_cv_wrong_key();
  test_tlsc_hrr_fails();
  test_tlsc_tls12_serverhello();
  test_tlsc_out_of_order();
  test_tlsc_alert();
  test_tlsc_user_canceled_table();
  test_tlsc_msgs_coalesced_one_record();
  test_tlsc_cert_split_across_records();
  test_tlsc_sh_checks();
  test_tlsc_sh_9846_checks();
  test_tlsc_ee_checks();
  test_tlsc_malformed();
  test_tlsc_ee_allowed_only();
  test_tlsc_split_msg_interleave();
  test_tlsc_missing_msgs();
  test_tlsc_rx_full_take();
  test_tlsc_unanchored_prefixes_skipped();
  test_tlsc_ee_sni_nonempty();
  test_tlsc_cert_entry_ext_refused();
  test_tlsc_ee_misplaced_ext();
  test_tlsc_abort_alert_table();
  test_tlsc_abort_alert_once();
  test_tlsc_abort_alert_no_room();
  test_tlsc_fail_forgets_dirs();
  test_tlsc_close_sends_warning();
  test_tlsc_close_notify_answered();
  test_tlsc_close_table();
  test_tlsc_close_then_read();
  test_tlsc_close_notify_no_room();
  test_tlsc_abort_rows_pinned();
  test_tlsc_ku_table();
  test_tlsc_ku_boundary();
  test_tlsc_ku_out_full();
  test_tlsc_certreq_anonymous();
  test_tlsc_certreq_empty_exts();
  test_tlsc_certreq_refused();
  test_tlsc_certreq_ext_types();
  test_tlsc_certreq_flight_no_room();
  test_tlsc_certreq_post_handshake();
  test_tlsc_openssl_certreq();
  test_tlsc_openssl_keyupdate();
  test_tlsc_openssl_bad_certificate();
  test_tlsc_openssl_hrr();
}
