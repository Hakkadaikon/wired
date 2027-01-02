#include "app/webrtc/srtp/srtp.h"

#include "app/webrtc/srtp/srtp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "srtp_vectors.h"
#include "test.h"

/* SRTP and SRTCP against the RFC 3711 Appendix B and RFC 7714 16, 17
 * vectors and against packets protected by pion/srtp (srtp_vectors.h). */

#define SRTPT_CAP 1500

static srtp srtpt_tx, srtpt_rx;
static u8   srtpt_buf[SRTPT_CAP];
static usz  srtpt_n;

/* RFC 3711 B.3 master key and salt. */
static const u8 srtpt_key[16]  = {0xe1, 0xf9, 0x7a, 0x0d, 0x3e, 0x01,
                                  0x8b, 0xe0, 0xd6, 0x4f, 0xa3, 0x2c,
                                  0x06, 0xde, 0x41, 0x39};
static const u8 srtpt_salt[14] = {0x0e, 0xc6, 0x75, 0xad, 0x49, 0x8a, 0xfe,
                                  0xeb, 0xb6, 0x96, 0x0b, 0x3a, 0xab, 0xe6};

static const u16 srtpt_profiles[2] = {SRTP_PROFILE_CM80, SRTP_PROFILE_GCM128};

static void srtpt_start(u16 profile) {
  CHECK(srtp_init(&srtpt_tx, profile, srtpt_key, srtpt_salt) == 1);
  CHECK(srtp_init(&srtpt_rx, profile, srtpt_key, srtpt_salt) == 1);
}

static void srtpt_load(wired_span p) {
  bytes_memcpy(srtpt_buf, p.p, p.n);
  srtpt_n = p.n;
}

static int srtpt_is(wired_span want) {
  return bytes_span_eq(wired_span_of(srtpt_buf, srtpt_n), want);
}

/* A 20-octet RTP packet of ssrc with sequence number seq, unprotected. */
static void srtpt_plain(u32 ssrc, u16 seq) {
  bytes_memset(srtpt_buf, 0x42, 20);
  srtpt_buf[0] = 0x80;
  srtpt_buf[1] = 96;
  be_put_be16(srtpt_buf + 2, seq);
  be_put_be32(srtpt_buf + 8, ssrc);
  srtpt_n = 20;
}

/* The same packet as the sender at ROC roc protects it. */
static void srtpt_sealed(u32 ssrc, u32 roc, u16 seq) {
  const srtp_xf* xf = srtp_xf_of(srtpt_tx.profile);
  srtpt_plain(ssrc, seq);
  srtp_job j = {srtpt_buf, 20, 12, ssrc, (u64)roc << 16 | seq, 0};
  xf->seal(&srtpt_tx.rtp, &j);
  srtpt_n += xf->tag_n;
}

static int srtpt_rx_rtp(u32 ssrc, u32 roc, u16 seq) {
  srtpt_sealed(ssrc, roc, seq);
  return srtp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n);
}

static void srtpt_sealed_rtcp(u32 ssrc, u32 idx) {
  const srtp_xf* xf = srtp_xf_of(srtpt_tx.profile);
  bytes_memset(srtpt_buf, 0, 8);
  srtpt_buf[0] = 0x80;
  srtpt_buf[1] = 201;
  srtpt_buf[3] = 1;
  be_put_be32(srtpt_buf + 4, ssrc);
  srtp_job j = {srtpt_buf, 8, 8, ssrc, idx, SRTCP_E};
  xf->seal_rtcp(&srtpt_tx.rtcp, &j);
  srtpt_n = 8 + 4 + xf->tag_n;
}

static int srtpt_rx_rtcp(u32 ssrc, u32 idx) {
  srtpt_sealed_rtcp(ssrc, idx);
  return srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n);
}

/* RFC 3711 B.2: keystream blocks 0-2 and 0xfeff-0xff01. */
static void test_srtp_cm_keystream(void) {
  static const u8 key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                             0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  static const u8 lo[48]  = {
      0xe0, 0x3e, 0xad, 0x09, 0x35, 0xc9, 0x5e, 0x80, 0xe1, 0x66, 0xb1, 0x6d,
      0xd9, 0x2b, 0x4e, 0xb4, 0xd2, 0x35, 0x13, 0x16, 0x2b, 0x02, 0xd0, 0xf7,
      0x2a, 0x43, 0xa2, 0xfe, 0x4a, 0x5f, 0x97, 0xab, 0x41, 0xe9, 0x5b, 0x3b,
      0xb0, 0xa2, 0xe8, 0xdd, 0x47, 0x79, 0x01, 0xe4, 0xfc, 0xa8, 0x94, 0xc0};
  static const u8 hi[48] = {
      0xec, 0x8c, 0xdf, 0x73, 0x98, 0x60, 0x7c, 0xb0, 0xf2, 0xd2, 0x16, 0x75,
      0xea, 0x9e, 0xa1, 0xe4, 0x36, 0x2b, 0x7c, 0x3c, 0x67, 0x73, 0x51, 0x63,
      0x18, 0xa0, 0x77, 0xd7, 0xfc, 0x50, 0x73, 0xae, 0x6a, 0x2c, 0xc3, 0x78,
      0x78, 0x89, 0x37, 0x4f, 0xbe, 0xb4, 0xc8, 0x1b, 0x17, 0xba, 0x6c, 0x44};
  u8      iv[16] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0x00, 0x00};
  u8      ks[48] = {0};
  gcm_key k;
  gcm_key_init(&k, key);
  srtp_cm_xor(&k, iv, ks, sizeof ks);
  CHECK(bytes_span_eq(wired_span_of(ks, 48), wired_span_of(lo, 48)));
  iv[14] = 0xfe;
  iv[15] = 0xff;
  bytes_memset(ks, 0, sizeof ks);
  srtp_cm_xor(&k, iv, ks, 47); /* 3711-002: a partial last block */
  CHECK(bytes_span_eq(wired_span_of(ks, 47), wired_span_of(hi, 47)));
  CHECK(ks[47] == 0);
}

static int srtpt_enc_is(const srtp_keys* k, const u8 want[16]) {
  u8 got[16];
  for (usz i = 0; i < 4; i++) {
    be_put_be32(got + 4 * i, k->enc.aes.rk[i]);
  }
  return bytes_span_eq(wired_span_of(got, 16), wired_span_of(want, 16));
}

static int srtpt_mac_is(const srtp_keys* k, const u8 want[20]) {
  u8 a[20], b[20];
  hmac_sha1_mac2(&k->mac, wired_span_of(srtpt_key, 16), wired_span_of(0, 0), a);
  hmac_sha1(wired_span_of(want, 20), wired_span_of(srtpt_key, 16), b);
  return bytes_span_eq(wired_span_of(a, 20), wired_span_of(b, 20));
}

/* RFC 3711 B.3 (labels 0-2); labels 3-5 computed with Go crypto/aes. */
static void test_srtp_key_derivation(void) {
  static const u8 enc[2][16] = {
      {0xc6, 0x1e, 0x7a, 0x93, 0x74, 0x4f, 0x39, 0xee, 0x10, 0x73, 0x4a, 0xfe,
       0x3f, 0xf7, 0xa0, 0x87},
      {0x4c, 0x1a, 0xa4, 0x5a, 0x81, 0xf7, 0x3d, 0x61, 0xc8, 0x00, 0xbb, 0xb0,
       0x0f, 0xbb, 0x1e, 0xaa}};
  static const u8 auth[2][20] = {
      {0xce, 0xbe, 0x32, 0x1f, 0x6f, 0xf7, 0x71, 0x6b, 0x6f, 0xd4,
       0xab, 0x49, 0xaf, 0x25, 0x6a, 0x15, 0x6d, 0x38, 0xba, 0xa4},
      {0x8d, 0x54, 0x53, 0x4f, 0xeb, 0x49, 0xae, 0x8e, 0x79, 0x93,
       0xa6, 0xbd, 0x0b, 0x84, 0x4f, 0xc3, 0x23, 0xa9, 0x3d, 0xfd}};
  static const u8 salt[2][14] = {
      {0x30, 0xcb, 0xbc, 0x08, 0x86, 0x3d, 0x8c, 0x85, 0xd4, 0x9d, 0xb3, 0x4a,
       0x9a, 0xe1},
      {0x95, 0x81, 0xc7, 0xad, 0x87, 0xb3, 0xe5, 0x30, 0xbf, 0x3e, 0x44, 0x54,
       0xa8, 0xb3}};
  srtpt_start(SRTP_PROFILE_CM80);
  const srtp_keys* k[2] = {&srtpt_rx.rtp, &srtpt_rx.rtcp};
  for (usz i = 0; i < 2; i++) {
    CHECK(srtpt_enc_is(k[i], enc[i]));
    CHECK(srtpt_mac_is(k[i], auth[i]));
    CHECK(bytes_span_eq(
        wired_span_of(k[i]->salt, 14), wired_span_of(salt[i], 14)));
  }
}

#define SRTPT_SPAN(a) {a, sizeof a}

static const wired_span srtpt_rtp[4] = {
    SRTPT_SPAN(srtpv_rtp0), SRTPT_SPAN(srtpv_rtp1), SRTPT_SPAN(srtpv_rtp2),
    SRTPT_SPAN(srtpv_rtp3)};
static const wired_span srtpt_srtp[2][4] = {
    {SRTPT_SPAN(srtpv_cm_rtp0), SRTPT_SPAN(srtpv_cm_rtp1),
     SRTPT_SPAN(srtpv_cm_rtp2), SRTPT_SPAN(srtpv_cm_rtp3)},
    {SRTPT_SPAN(srtpv_gcm_rtp0), SRTPT_SPAN(srtpv_gcm_rtp1),
     SRTPT_SPAN(srtpv_gcm_rtp2), SRTPT_SPAN(srtpv_gcm_rtp3)}};
static const wired_span srtpt_srtcp[2][2] = {
    {SRTPT_SPAN(srtpv_cm_rtcp0), SRTPT_SPAN(srtpv_cm_rtcp1)},
    {SRTPT_SPAN(srtpv_gcm_rtcp0), SRTPT_SPAN(srtpv_gcm_rtcp1)}};

/* pion's packets and ours are the same octets, across the SEQ wrap. */
static void srtpt_pion_rtp(usz p) {
  srtpt_start(srtpt_profiles[p]);
  for (usz i = 0; i < 4; i++) {
    srtpt_load(srtpt_rtp[i]);
    CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
    CHECK(srtpt_is(srtpt_srtp[p][i]));
    CHECK(srtp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
    CHECK(srtpt_is(srtpt_rtp[i]));
  }
}

/* Our first index is 0 (RFC 3711 3.4), pion's is 1: the packets agree from
 * our second one on, and a receiver takes either start. */
static void srtpt_pion_rtcp(usz p) {
  const wired_span plain = SRTPT_SPAN(srtpv_rtcp);
  const srtp_xf*   xf    = srtp_xf_of(srtpt_profiles[p]);
  srtpt_start(srtpt_profiles[p]);
  srtpt_load(plain);
  CHECK(srtcp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
  CHECK(srtpt_n == plain.n + 4 + xf->tag_n);
  CHECK(be_get_be32(srtpt_buf + srtpt_n - xf->word_off) == SRTCP_E);
  CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
  CHECK(srtpt_is(plain));
  for (usz i = 0; i < 2; i++) {
    srtpt_load(plain);
    CHECK(srtcp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
    CHECK(srtpt_is(srtpt_srtcp[p][i]));
  }
  CHECK(srtp_init(&srtpt_rx, srtpt_profiles[p], srtpt_key, srtpt_salt));
  for (usz i = 0; i < 2; i++) {
    srtpt_load(srtpt_srtcp[p][i]);
    CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
    CHECK(srtpt_is(plain));
  }
}

static void test_srtp_matches_pion(void) {
  for (usz p = 0; p < 2; p++) {
    srtpt_pion_rtp(p);
    srtpt_pion_rtcp(p);
  }
}

/* The software AES path gives the same packets. */
static void test_srtp_matches_pion_scalar(void) {
  int was       = gcmx86_cached;
  gcmx86_cached = 1;
  test_srtp_matches_pion();
  test_srtp_cm_keystream();
  gcmx86_cached = was;
}

/* One packet of n octets, sealed with the CPU's AES instructions (soft = 0)
 * or without. */
static usz srtpt_path_seal(u16 profile, int soft, usz n, u8* p) {
  static srtp     s;
  static const u8 key[16] = {7, 1}, salt[14] = {3, 2};
  int             was = gcmx86_cached;
  for (usz i = 0; i < n; i++) {
    p[i] = (u8)(i * 7);
  }
  p[0]          = 0x80;
  gcmx86_cached = soft;
  CHECK(srtp_init(&s, profile, key, salt));
  CHECK(srtp_protect(&s, p, &n, 1500));
  gcmx86_cached = was;
  return n;
}

/* Both paths give the same packet, at each way a length can end (RFC 3711
 * 4.1.1, RFC 7714 8). */
static void test_srtp_paths_agree(void) {
  static const u16 profiles[2] = {SRTP_PROFILE_CM80, SRTP_PROFILE_GCM128};
  u8               hw[1500], soft[1500];
  for (usz n = RTP_FIXED_HDR; n <= 1200; n += n < 300 ? 1 : 97) {
    for (usz i = 0; i < 2; i++) {
      usz a = srtpt_path_seal(profiles[i], 0, n, hw);
      usz b = srtpt_path_seal(profiles[i], 1, n, soft);
      CHECK(bytes_span_eq(wired_span_of(hw, a), wired_span_of(soft, b)));
    }
  }
}

/* RFC 7714 16, 17 start from session keys: put them in place. */
static void srtpt_7714_keys(srtp* s) {
  static const u8 salt[14] = {0x51, 0x75, 0x69, 0x64, 0x20, 0x70, 0x72,
                              0x6f, 0x20, 0x71, 0x75, 0x6f, 0,    0};
  u8              key[16];
  for (usz i = 0; i < 16; i++) {
    key[i] = (u8)i;
  }
  CHECK(srtp_init(s, SRTP_PROFILE_GCM128, key, salt) == 1);
  gcm_key_init(&s->rtp.enc, key);
  gcm_key_init(&s->rtcp.enc, key);
  bytes_memcpy(s->rtp.salt, salt, 14);
  bytes_memcpy(s->rtcp.salt, salt, 14);
}

/* RFC 7714 16.1.1 (recomputed with Go crypto/cipher). */
static void test_srtp_gcm_rfc7714_rtp(void) {
  static const char text[]   = "Gallia est omnis divisa in partes tres";
  static const u8   head[12] = {0x80, 0x40, 0xf1, 0x7b, 0x80, 0x41,
                                0xf8, 0xd3, 0x55, 0x01, 0xa0, 0xb2};
  static const u8   want[54] = {
      0xf2, 0x4d, 0xe3, 0xa3, 0xfb, 0x34, 0xde, 0x6c, 0xac, 0xba, 0x86,
      0x1c, 0x9d, 0x7e, 0x4b, 0xca, 0xbe, 0x63, 0x3b, 0xd5, 0x0d, 0x29,
      0x4e, 0x6f, 0x42, 0xa5, 0xf4, 0x7a, 0x51, 0xc7, 0xd1, 0x9b, 0x36,
      0xde, 0x3a, 0xdf, 0x88, 0x33, 0x89, 0x9d, 0x7f, 0x27, 0xbe, 0xb1,
      0x6a, 0x91, 0x52, 0xcf, 0x76, 0x5e, 0xe4, 0x39, 0x0c, 0xce};
  srtpt_7714_keys(&srtpt_tx);
  srtpt_7714_keys(&srtpt_rx);
  bytes_memcpy(srtpt_buf, head, 12);
  bytes_memcpy(srtpt_buf + 12, text, 38);
  srtpt_n = 50;
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
  CHECK(srtpt_n == 66);
  CHECK(bytes_span_eq(wired_span_of(srtpt_buf, 12), wired_span_of(head, 12)));
  CHECK(bytes_span_eq(
      wired_span_of(srtpt_buf + 12, 54), wired_span_of(want, 54)));
  CHECK(srtp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
  CHECK(bytes_span_eq(
      wired_span_of(srtpt_buf + 12, srtpt_n - 12),
      wired_span_of((const u8*)text, 38)));
}

/* RFC 7714 17.1 (encrypted) and 17.3 (E = 0), recomputed with Go. */
static void test_srtp_gcm_rfc7714_rtcp(void) {
  static const u8 plain[60] = {
      0x81, 0xc8, 0x00, 0x0d, 0x4d, 0x61, 0x72, 0x73, 0x4e, 0x54, 0x50,
      0x31, 0x4e, 0x54, 0x50, 0x32, 0x52, 0x54, 0x50, 0x20, 0x00, 0x00,
      0x04, 0x2a, 0x00, 0x00, 0xe9, 0x30, 0x4c, 0x75, 0x6e, 0x61, 0xde,
      0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
      0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef};
  static const u8 sealed[64] = {
      0x63, 0xe9, 0x48, 0x85, 0xdc, 0xda, 0xb6, 0x7c, 0xa7, 0x27, 0xd7,
      0x66, 0x2f, 0x6b, 0x7e, 0x99, 0x7f, 0xf5, 0xc0, 0xf7, 0x6c, 0x06,
      0xf3, 0x2d, 0xc6, 0x76, 0xa5, 0xf1, 0x73, 0x0d, 0x6f, 0xda, 0x4c,
      0xe0, 0x9b, 0x46, 0x86, 0x30, 0x3d, 0xed, 0x0b, 0xb9, 0x27, 0x5b,
      0xc8, 0x4a, 0xa4, 0x58, 0x96, 0xcf, 0x4d, 0x2f, 0xc5, 0xab, 0xf8,
      0x72, 0x45, 0xd9, 0xea, 0xde, 0x80, 0x00, 0x05, 0xd4};
  static const u8  clear[20] = {0x84, 0x1d, 0xd9, 0x68, 0x3d, 0xd7, 0x8e,
                                0xc9, 0x2a, 0xe5, 0x87, 0x90, 0x12, 0x5f,
                                0x62, 0xb3, 0x00, 0x00, 0x05, 0xd4};
  const wired_span want      = {plain, 52};
  srtpt_7714_keys(&srtpt_tx);
  srtpt_tx.n                    = 1;
  srtpt_tx.streams[0].ssrc      = 0x4d617273;
  srtpt_tx.streams[0].rtcp.top  = 0x5d3;
  srtpt_tx.streams[0].rtcp.live = 1;
  srtpt_load(want);
  CHECK(srtcp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
  CHECK(srtpt_n == 72);
  CHECK(bytes_span_eq(
      wired_span_of(srtpt_buf + 8, 64), wired_span_of(sealed, 64)));
  srtpt_7714_keys(&srtpt_rx);
  CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
  CHECK(srtpt_is(want));
  srtpt_7714_keys(&srtpt_rx);
  srtpt_load(want);
  bytes_memcpy(srtpt_buf + 52, clear, 20);
  srtpt_n = 72;
  CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
  CHECK(srtpt_is(want));
  CHECK(srtpt_rx.streams[0].rtcp.top == 0x5d4);
}

/* 3711-036: E = 0 is authenticated and replay-checked, not decrypted. */
static void test_srtcp_unencrypted(void) {
  const wired_span want = SRTPT_SPAN(srtpv_rtcp);
  const wired_span pkt  = SRTPT_SPAN(srtpv_cm_clear);
  srtpt_start(SRTP_PROFILE_CM80);
  srtpt_load(pkt);
  srtpt_buf[9] ^= 1;
  CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 0);
  srtpt_load(pkt);
  CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
  CHECK(srtpt_is(want));
  srtpt_load(pkt);
  CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 0);
}

/* 3711-013, 029, 030: a second copy, and the window's two edges. */
static void srtpt_replay(void) {
  CHECK(srtpt_rx_rtp(7, 0, 5000) == 1);
  CHECK(srtpt_rx_rtp(7, 0, 5000) == 0);
  CHECK(srtpt_rx.replayed == 1);
  CHECK(srtpt_rx_rtp(7, 0, 5000 - SRTP_WINDOW) == 0);
  CHECK(srtpt_rx_rtp(7, 0, 5001 - SRTP_WINDOW) == 1);
  CHECK(srtpt_rx_rtp(7, 0, 5001 - SRTP_WINDOW) == 0);
  CHECK(srtpt_rx_rtp(7, 0, 4999) == 1);
  CHECK(srtpt_rx_rtp(7, 0, 5002) == 1); /* 5001 stays open */
  CHECK(srtpt_rx_rtp(7, 0, 5001) == 1);
  CHECK(srtpt_rx_rtp(7, 0, 5001) == 0);
  CHECK(srtpt_rx_rtp(7, 0, 5002 + 3 * SRTP_WINDOW) == 1); /* past it all */
  CHECK(srtpt_rx_rtp(7, 0, 5001 + 3 * SRTP_WINDOW) == 1);
  CHECK(srtpt_rx_rtp(7, 0, 5002) == 0);
  CHECK(srtpt_rx_rtp(7, 0, 5003 + 4 * SRTP_WINDOW) == 1); /* W + 1 on */
  CHECK(srtpt_rx_rtp(7, 0, 5002 + 4 * SRTP_WINDOW) == 1);
}

/* 3711-022..026: the wrap, and late packets around it. */
static void srtpt_wrap(void) {
  CHECK(srtpt_rx_rtp(7, 0, 65534) == 1);
  CHECK(srtpt_rx_rtp(7, 1, 1) == 1); /* 65535 and 0 missing */
  CHECK(srtpt_rx.streams[0].rtp.top == 0x10001);
  CHECK(srtpt_rx_rtp(7, 0, 65535) == 1); /* late, previous ROC */
  CHECK(srtpt_rx.streams[0].rtp.top == 0x10001);
  CHECK(srtpt_rx_rtp(7, 1, 0) == 1);
  CHECK(srtpt_rx_rtp(7, 0, 65535) == 0);
  CHECK(srtpt_rx_rtp(7, 0, 65534) == 0);
  CHECK(srtpt_rx_rtp(7, 1, 2) == 1);
  CHECK(srtpt_rx.auth_fail == 0);
}

/* 3711-023: SEQ 65535 after a first SEQ 3 has no index at ROC 0, even for
 * a packet sealed at ROC 2^32-1. */
static void srtpt_before_roc0(void) {
  CHECK(srtpt_rx_rtp(9, 0, 3) == 1);
  CHECK(srtpt_rx_rtp(9, 0xffffffff, 65535) == 0);
  CHECK(srtpt_rx_rtp(9, 0, 65535) == 0);
  CHECK(srtpt_rx.streams[0].rtp.top == 3);
  CHECK(srtpt_rx_rtp(9, 0, 4) == 1);
}

/* 3711-022, Appendix A: exactly 2^15 apart keeps ROC. */
static void srtpt_half_range(void) {
  CHECK(srtpt_rx_rtp(9, 0, 100) == 1);
  CHECK(srtpt_rx_rtp(9, 0, 100 + 32768) == 1);
  CHECK(srtpt_rx.streams[0].rtp.top == 100 + 32768);
  CHECK(srtpt_rx_rtp(9, 1, 99) == 1); /* 32769 back in SEQ: ROC 1 */
  CHECK(srtpt_rx.streams[0].rtp.top == 0x10000 + 99);
  CHECK(srtpt_rx_rtp(8, 0, 100 + 32768) == 1);
  CHECK(srtpt_rx_rtp(8, 1, 100) == 0); /* 32768 back: still ROC 0 */
  CHECK(srtpt_rx.auth_fail == 0);
}

/* Every octet changed, in turn: refused with nothing stored, and the real
 * packet still passes. */
static void srtpt_forged(void) {
  srtpt_sealed(11, 0, 50);
  usz n = srtpt_n;
  for (usz i = 0; i < n; i++) {
    srtpt_sealed(11, 0, 50);
    srtpt_buf[i] ^= 0x01;
    CHECK(srtp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 0);
    CHECK(srtpt_n == n);
  }
  CHECK(srtpt_rx.n == 0);
  CHECK(srtpt_rx_rtp(11, 0, 50) == 1);
  srtpt_sealed(11, 0, 30000);
  srtpt_buf[n - 1] ^= 0x80;
  CHECK(srtp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 0);
  CHECK(srtpt_rx.streams[0].rtp.top == 50);
  CHECK(srtpt_rx_rtp(11, 0, 30000) == 1);
}

/* CVE-2013-2139, CVE-2016-1970: a header that passes the end of the packet
 * is refused before the tag is looked at. */
static void srtpt_header_past_end(void) {
  static const u8 first[3] = {0x8f, 0x90, 0x40}; /* CC 15, X, version 1 */
  for (usz i = 0; i < 3; i++) {
    srtpt_sealed(11, 0, 50);
    srtpt_buf[0]  = first[i];
    srtpt_buf[14] = srtpt_buf[15] = 0xff;
    CHECK(srtp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 0);
  }
  CHECK(srtpt_rx.auth_fail == 0 && srtpt_rx.n == 0);
}

static void srtpt_forged_rtcp(void) {
  srtpt_sealed_rtcp(11, 5);
  usz n = srtpt_n;
  for (usz i = 0; i < n; i++) {
    srtpt_sealed_rtcp(11, 5);
    srtpt_buf[i] ^= 0x80;
    CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 0);
    CHECK(srtpt_n == n);
  }
  CHECK(srtpt_rx.n == 0);
  CHECK(srtpt_rx_rtcp(11, 5) == 1);
}

/* 3711-007: one window per SSRC; a full table refuses new SSRCs only. */
static void srtpt_table_full(void) {
  for (u32 i = 0; i < SRTP_SSRC_MAX; i++) {
    CHECK(srtpt_rx_rtp(100 + i, 0, 9) == 1);
  }
  CHECK(srtpt_rx_rtp(1, 0, 9) == 0);
  CHECK(srtpt_rx_rtcp(1, 0) == 0);
  CHECK(srtpt_rx_rtp(100 + SRTP_SSRC_MAX - 1, 0, 10) == 1);
  CHECK(srtpt_rx_rtcp(100, 0) == 1);
  for (u32 i = 0; i < SRTP_SSRC_MAX; i++) {
    srtpt_plain(100 + i, 9);
    CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
  }
  srtpt_plain(1, 9);
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 0);
  CHECK(srtpt_n == 20 && srtpt_buf[12] == 0x42);
}

/* 3711-048, 7714-012: a sender never repeats or goes back. */
static void srtpt_tx_forward(void) {
  static const u16 seq[6] = {65535, 65535, 65534, 0, 0, 1};
  static const int ok[6]  = {1, 0, 0, 1, 0, 1};
  for (usz i = 0; i < 6; i++) {
    srtpt_plain(5, seq[i]);
    CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == ok[i]);
  }
  CHECK(srtpt_tx.streams[0].rtp.top == 0x10001);
}

/* 3711-062, 7714-022: the last SRTP index is used once, and then neither
 * side wraps to index 0. */
static void srtpt_rtp_lifetime(void) {
  srtpt_plain(5, 0);
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
  srtpt_tx.streams[0].rtp.top = SRTP_IDX_MAX - 1;
  srtpt_plain(5, 65535);
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 1);
  srtpt_plain(5, 0);
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 0);
  CHECK(srtpt_rx_rtp(5, 0, 0) == 1);
  srtpt_rx.streams[0].rtp.top = SRTP_IDX_MAX;
  CHECK(srtpt_rx_rtp(5, 0, 1) == 0);
}

static void srtpt_rtcp_send(int want) {
  const wired_span p = SRTPT_SPAN(srtpv_rtcp);
  srtpt_load(p);
  CHECK(srtcp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == want);
}

static void srtpt_rtcp_lifetime(void) {
  srtpt_rtcp_send(1);
  srtpt_tx.streams[0].rtcp.top = SRTCP_IDX_MAX - 1;
  srtpt_rtcp_send(1);
  CHECK(srtcp_unprotect(&srtpt_rx, srtpt_buf, &srtpt_n) == 1);
  srtpt_rtcp_send(0);
}

/* 3711-008, 038: SRTCP has its own list, jumps ahead freely. */
static void srtpt_rtcp_replay(void) {
  CHECK(srtpt_rx_rtp(3, 0, 40) == 1);
  CHECK(srtpt_rx_rtcp(3, 40) == 1);
  CHECK(srtpt_rx_rtcp(3, 40) == 0);
  CHECK(srtpt_rx_rtcp(3, 39) == 1);
  CHECK(srtpt_rx_rtcp(3, 1000000) == 1);
  CHECK(srtpt_rx_rtcp(3, 1000000 - SRTP_WINDOW) == 0);
  CHECK(srtpt_rx_rtp(3, 0, 41) == 1);
}

static int srtpt_open_n(usz n, int rtcp) {
  usz len = n;
  return rtcp ? srtcp_unprotect(&srtpt_rx, srtpt_buf, &len)
              : srtp_unprotect(&srtpt_rx, srtpt_buf, &len);
}

/* 3711-005, 040: every truncation, and a header that passes the tag. */
static void srtpt_malformed(void) {
  srtpt_sealed(2, 0, 1);
  for (usz n = 0; n < srtpt_n; n++) {
    CHECK(srtpt_open_n(n, 0) == 0);
  }
  srtpt_sealed_rtcp(2, 1);
  for (usz n = 0; n < srtpt_n; n++) {
    CHECK(srtpt_open_n(n, 1) == 0);
  }
  srtpt_sealed(2, 0, 1);
  srtpt_buf[0] = 0x8f; /* 15 CSRCs in a 20-octet packet */
  CHECK(srtpt_open_n(srtpt_n, 0) == 0);
  srtpt_buf[0] = 0x40; /* version 1 */
  CHECK(srtpt_open_n(srtpt_n, 0) == 0);
  CHECK(srtpt_rx.n == 0);
}

/* A packet whose tag does not fit in the buffer, or that is not one. */
static void srtpt_tx_limits(void) {
  usz tag = srtp_xf_of(srtpt_tx.profile)->tag_n;
  srtpt_plain(5, 1);
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, 20 + tag - 1) == 0);
  CHECK(srtpt_n == 20 && srtpt_buf[12] == 0x42 && srtpt_tx.n == 0);
  CHECK(srtcp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, 24 + tag - 1) == 0);
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, 20 + tag) == 1);
  srtpt_n = 11;
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 0);
  srtpt_n = 7;
  CHECK(srtcp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 0);
}

/* 7714-023: after the wipe nothing passes and no key octet is left. */
static void srtpt_wiped(void) {
  u8 sum = 0;
  CHECK(srtpt_rx_rtp(2, 0, 1) == 1);
  srtp_wipe(&srtpt_rx);
  for (usz i = 0; i < sizeof srtpt_rx; i++) {
    sum |= ((const u8*)&srtpt_rx)[i];
  }
  CHECK(sum == 0);
  CHECK(srtpt_rx_rtp(2, 0, 2) == 0);
  CHECK(srtpt_rx_rtcp(2, 2) == 0);
  srtpt_rx = srtpt_tx;
  srtp_wipe(&srtpt_tx);
  srtpt_plain(2, 1);
  CHECK(srtp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 0);
  srtpt_n = 20;
  CHECK(srtcp_protect(&srtpt_tx, srtpt_buf, &srtpt_n, SRTPT_CAP) == 0);
}

static void test_srtp_state(void) {
  static void (*const cases[])(void) = {
      srtpt_replay,        srtpt_wrap,        srtpt_before_roc0,
      srtpt_half_range,    srtpt_forged,      srtpt_forged_rtcp,
      srtpt_table_full,    srtpt_tx_forward,  srtpt_rtp_lifetime,
      srtpt_rtcp_lifetime, srtpt_rtcp_replay, srtpt_malformed,
      srtpt_tx_limits,     srtpt_wiped,       srtpt_header_past_end};
  for (usz i = 0; i < 2 * (sizeof cases / sizeof cases[0]); i++) {
    srtpt_start(srtpt_profiles[i % 2]);
    cases[i / 2]();
  }
}

/* A profile that is not offered leaves the direction closed. */
static void test_srtp_init_unknown(void) {
  CHECK(srtp_init(&srtpt_rx, 0x0008, srtpt_key, srtpt_salt) == 0);
  CHECK(srtp_init(&srtpt_rx, 0x0002, srtpt_key, srtpt_salt) == 0);
  CHECK(srtp_init(&srtpt_rx, 0, srtpt_key, srtpt_salt) == 0);
  CHECK(srtpt_rx.profile == 0);
}

void test_srtp(void) {
  test_srtp_cm_keystream();
  test_srtp_key_derivation();
  test_srtp_matches_pion();
  test_srtp_matches_pion_scalar();
  test_srtp_paths_agree();
  test_srtp_gcm_rfc7714_rtp();
  test_srtp_gcm_rfc7714_rtcp();
  test_srtcp_unencrypted();
  test_srtp_state();
  test_srtp_init_unknown();
}
