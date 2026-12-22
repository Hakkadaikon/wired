#include "tls/record/tlsrec.h"

#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "crypto/symmetric/aead/gcm/gcm.h"
#include "rfc8448_golden.h"
#include "test.h"
#include "transport/packet/protect/protect/protect.h"

/* RFC 9846 5 record layer, pinned to the RFC 8448 3 protected records. */

/* d keyed from secret; 1 when the derived key/iv equal the RFC's */
static int tlsrt_keys(
    tlsrec_dir* d, const u8* secret, const u8* key, const u8* iv) {
  tlsrec_keys(d, secret);
  return bytes_span_eq(wired_span_of(d->key, 16), wired_span_of(key, 16)) &&
         bytes_span_eq(wired_span_of(d->iv, 12), wired_span_of(iv, 12)) &&
         d->seq == 0;
}

/* Open a copy of rec (n bytes) into buf. */
static int tlsrt_open(
    tlsrec_dir* d, const u8* rec, usz n, u8* buf, u8* type, wired_span* c) {
  bytes_memcpy(buf, rec, n);
  return tlsrec_open(d, wired_mspan_of(buf, n), type, c);
}

static void test_tlsrec_rfc8448_server_hs_record(void) {
  static u8  buf[sizeof(r8448_rec_s_hs)];
  static u8  flight[1024];
  tlsrec_dir d;
  u8         type = 0;
  wired_span c    = {0};
  usz        n    = 0;
  CHECK(tlsrt_keys(&d, r8448_s_hs, r8448_s_hs_key, r8448_s_hs_iv));
  CHECK(tlsrec_deframe(wired_span_of(r8448_rec_s_hs, sizeof(buf))) == 679);
  CHECK(tlsrec_deframe(wired_span_of(r8448_rec_s_hs, 678)) == 0);
  CHECK(tlsrec_deframe(wired_span_of(r8448_rec_s_hs, 4)) == 0);
  CHECK(tlsrt_open(&d, r8448_rec_s_hs, sizeof(buf), buf, &type, &c));
  bytes_memcpy(flight + n, r8448_ee, sizeof(r8448_ee)), n += sizeof(r8448_ee);
  bytes_memcpy(flight + n, r8448_cert, sizeof(r8448_cert));
  n += sizeof(r8448_cert);
  bytes_memcpy(flight + n, r8448_cv, sizeof(r8448_cv)), n += sizeof(r8448_cv);
  bytes_memcpy(flight + n, r8448_sfin, sizeof(r8448_sfin));
  n += sizeof(r8448_sfin);
  CHECK(type == TLSREC_HANDSHAKE && d.seq == 1);
  CHECK(bytes_span_eq(c, wired_span_of(flight, n)));
}

static void test_tlsrec_rfc8448_client_fin_record(void) {
  u8         out[128], buf[sizeof(r8448_rec_c_fin)];
  wired_obuf ob = {out, sizeof(out), 0};
  tlsrec_dir d, r;
  u8         type = 0;
  wired_span c    = {0};
  CHECK(tlsrt_keys(&d, r8448_c_hs, r8448_c_hs_key, r8448_c_hs_iv));
  CHECK(
      tlsrec_seal(
          &d, TLSREC_HANDSHAKE, wired_span_of(r8448_cfin, sizeof(r8448_cfin)),
          &ob) == sizeof(buf));
  CHECK(bytes_span_eq(
      wired_span_of(out, ob.len), wired_span_of(r8448_rec_c_fin, sizeof(buf))));
  CHECK(d.seq == 1);
  tlsrec_keys(&r, r8448_c_hs);
  CHECK(tlsrt_open(&r, r8448_rec_c_fin, sizeof(buf), buf, &type, &c));
  CHECK(type == TLSREC_HANDSHAKE && c.n == sizeof(r8448_cfin));
}

static void test_tlsrec_rfc8448_app_records(void) {
  u8         pt[50], out[128], buf[72];
  wired_obuf ob = {out, sizeof(out), 0};
  tlsrec_dir d;
  u8         type = 0;
  wired_span c    = {0};
  for (usz i = 0; i < sizeof(pt); i++) {
    pt[i] = (u8)i;
  }
  CHECK(tlsrt_keys(&d, r8448_c_ap, r8448_c_ap_key, r8448_c_ap_iv));
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(pt, 50), &ob) == 72);
  CHECK(bytes_span_eq(
      wired_span_of(out, 72), wired_span_of(r8448_rec_c_app, 72)));
  /* the server's NewSessionTicket record took sequence number 0 */
  CHECK(tlsrt_keys(&d, r8448_s_ap, r8448_s_ap_key, r8448_s_ap_iv));
  CHECK(!tlsrt_open(&d, r8448_rec_s_app, 72, buf, &type, &c));
  d.seq = 1;
  CHECK(tlsrt_open(&d, r8448_rec_s_app, 72, buf, &type, &c));
  CHECK(type == TLSREC_APPDATA);
  CHECK(bytes_span_eq(c, wired_span_of(pt, 50)));
}

/* A protected record of inner bytes under d at d->seq, sealed with the
 * AEAD directly (tlsrec_seal refuses what this forges). */
static usz tlsrt_forge(const tlsrec_dir* d, usz inner_n, u8* out) {
  u8     nonce[GCM_NONCE];
  aes128 a;
  out[0] = TLSREC_APPDATA, out[1] = 3, out[2] = 3;
  be_put_be16(out + 3, (u16)(inner_n + GCM_TAG));
  bytes_memset(out + 5, 0, inner_n);
  out[5 + inner_n - 1] = TLSREC_APPDATA;
  aes128_init(&a, d->key);
  protect_nonce(d->iv, d->seq, nonce);
  return 5 + gcm_seal(
                 &(gcm_ctx){&a, nonce, wired_span_of(out, 5)},
                 wired_span_of(out + 5, inner_n), out + 5);
}

/* RFC 9846 5.2: inner plaintext over 2^14 + 1 is record_overflow even
 * when it authenticates; 5.3: the last sequence number is never used. */
static void test_tlsrec_inner_limits(void) {
  static u8  rec[TLSREC_HDR + TLSREC_CT_MAX];
  tlsrec_dir d = {0};
  u8         type;
  wired_span c;
  usz        n = tlsrt_forge(&d, TLSREC_PLAIN_MAX + 1, rec);
  CHECK(tlsrec_open(&d, wired_mspan_of(rec, n), &type, &c));
  d.seq = 0;
  n     = tlsrt_forge(&d, TLSREC_PLAIN_MAX + 2, rec);
  CHECK(!tlsrec_open(&d, wired_mspan_of(rec, n), &type, &c));
  d.seq = ~(u64)0;
  n     = tlsrt_forge(&d, 1, rec);
  CHECK(!tlsrec_open(&d, wired_mspan_of(rec, n), &type, &c));
}

static void test_tlsrec_oversize(void) {
  static u8  big[TLSREC_PLAIN_MAX + 1];
  static u8  out[TLSREC_HDR + TLSREC_CT_MAX + 1];
  u8         hdr[5] = {TLSREC_APPDATA, 3, 3, 0x41, 0x00}; /* 2^14 + 256 */
  wired_obuf ob     = {out, sizeof(out), 0};
  tlsrec_dir d      = {0};
  u8         type;
  wired_span c;
  CHECK(tlsrec_deframe(wired_span_of(hdr, 5)) == 0);
  hdr[4] = 1;
  CHECK(tlsrec_deframe(wired_span_of(hdr, 5)) == -1);
  CHECK(
      tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(big, sizeof(big)), &ob) ==
      0);
  CHECK(
      tlsrec_put_plain(
          TLSREC_HANDSHAKE, 1, wired_span_of(big, sizeof(big)), &ob) == 0);
  CHECK(
      tlsrec_seal(
          &d, TLSREC_APPDATA, wired_span_of(big, sizeof(big) - 1), &ob) ==
      TLSREC_HDR + TLSREC_PLAIN_MAX + 17);
  ob = (wired_obuf){out, 10, 0};
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(big, 1), &ob) == 0);
  CHECK(ob.len == 0);
  /* RFC 9846 5.1: an unprotected record carries at most 2^14 octets */
  ob = (wired_obuf){out, sizeof(out), 0};
  CHECK(
      tlsrec_put_plain(
          TLSREC_HANDSHAKE, 1, wired_span_of(big, TLSREC_PLAIN_MAX), &ob) ==
      TLSREC_HDR + TLSREC_PLAIN_MAX);
  CHECK(tlsrec_open(&d, wired_mspan_of(out, ob.len), &type, &c));
  out[3] = 0x40, out[4] = 0x01;
  CHECK(!tlsrec_open(&d, wired_mspan_of(out, ob.len + 1), &type, &c));
  /* RFC 9846 5.3's never-wrap rule is subsumed by the 2^24 seal limit
   * (5.5): ~0 is far past it */
  ob    = (wired_obuf){out, sizeof(out), 0};
  d.seq = ~(u64)0;
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(big, 1), &ob) == 0);
}

/* RFC 9846 5.5: the writer stops before the AES-GCM record limit; the
 * record at the limit is never sealed and nothing is written. */
static void test_tlsrec_seal_limit(void) {
  u8         pt[1] = {'x'}, out[64];
  wired_obuf ob    = {out, sizeof(out), 0};
  tlsrec_dir d;
  CHECK(tlsrt_keys(&d, r8448_c_ap, r8448_c_ap_key, r8448_c_ap_iv));
  d.seq = TLSREC_SEAL_LIMIT - 1;
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(pt, 1), &ob) != 0);
  CHECK(d.seq == TLSREC_SEAL_LIMIT);
  usz len = ob.len;
  CHECK(tlsrec_seal(&d, TLSREC_APPDATA, wired_span_of(pt, 1), &ob) == 0);
  CHECK(ob.len == len && d.seq == TLSREC_SEAL_LIMIT);
}

/* RFC 9846 5.5: receivers SHOULD NOT enforce the limit. */
static void test_tlsrec_open_past_seal_limit(void) {
  static u8  rec[TLSREC_HDR + 64];
  tlsrec_dir d = {0};
  u8         type;
  wired_span c;
  d.seq = TLSREC_SEAL_LIMIT + 5;
  usz n = tlsrt_forge(&d, 32, rec);
  CHECK(tlsrec_open(&d, wired_mspan_of(rec, n), &type, &c));
  CHECK(type == TLSREC_APPDATA);
}

/* RFC 9846 5.4: an inner plaintext of zeros only has no content type. */
static void test_tlsrec_all_zero_inner(void) {
  u8         out[64];
  wired_obuf ob      = {out, sizeof(out), 0};
  u8         zero[3] = {0};
  tlsrec_dir w = {0}, r = {0};
  u8         type = 9;
  wired_span c    = {0};
  CHECK(tlsrec_seal(&w, 0, wired_span_of(zero, 3), &ob) == 5 + 4 + 16);
  CHECK(!tlsrec_open(&r, wired_mspan_of(out, ob.len), &type, &c));
  CHECK(r.seq == 1); /* authenticated: the caller tells it from a bad tag */
  /* padding after a real type is stripped */
  ob      = (wired_obuf){out, sizeof(out), 0};
  r       = (tlsrec_dir){0};
  zero[0] = 'x';
  zero[1] = TLSREC_APPDATA;
  CHECK(tlsrec_seal(&w, 0, wired_span_of(zero, 3), &ob) > 0);
  r.seq = 1;
  CHECK(tlsrec_open(&r, wired_mspan_of(out, ob.len), &type, &c));
  CHECK(type == TLSREC_APPDATA && c.n == 1 && c.p[0] == 'x');
}

static void test_tlsrec_bad_tag(void) {
  u8         buf[sizeof(r8448_rec_s_hs)];
  tlsrec_dir d;
  u8         type;
  wired_span c;
  tlsrec_keys(&d, r8448_s_hs);
  bytes_memcpy(buf, r8448_rec_s_hs, sizeof(buf));
  buf[100] ^= 1;
  CHECK(!tlsrec_open(&d, wired_mspan_of(buf, sizeof(buf)), &type, &c));
  CHECK(d.seq == 0);
  /* the header is authenticated too (AAD) */
  bytes_memcpy(buf, r8448_rec_s_hs, sizeof(buf));
  buf[1] = 0x01;
  CHECK(!tlsrec_open(&d, wired_mspan_of(buf, sizeof(buf)), &type, &c));
  /* a length that disagrees with the record, or too short for a tag */
  CHECK(!tlsrec_open(&d, wired_mspan_of(buf, sizeof(buf) - 1), &type, &c));
  buf[3] = 0, buf[4] = 16;
  CHECK(!tlsrec_open(&d, wired_mspan_of(buf, 21), &type, &c));
}

/* RFC 9846 5: a ChangeCipherSpec record is not protected; it is handed
 * back as is, the sequence number untouched. */
static void test_tlsrec_ccs_passthrough(void) {
  u8         ccs[6] = {TLSREC_CCS, 3, 3, 0, 1, 1};
  tlsrec_dir d      = {0};
  u8         type   = 0;
  wired_span c      = {0};
  u8         out[16];
  wired_obuf ob = {out, sizeof(out), 0};
  CHECK(tlsrec_open(&d, wired_mspan_of(ccs, 6), &type, &c));
  CHECK(type == TLSREC_CCS && c.n == 1 && c.p[0] == 1 && d.seq == 0);
  CHECK(!tlsrec_open(&d, wired_mspan_of(ccs, 5), &type, &c));
  CHECK(!tlsrec_open(&d, wired_mspan_of(ccs, 4), &type, &c));
  CHECK(tlsrec_put_plain(TLSREC_HANDSHAKE, 1, wired_span_of(ccs, 2), &ob) == 7);
  CHECK(out[0] == TLSREC_HANDSHAKE && out[1] == 3 && out[2] == 1);
  CHECK(out[3] == 0 && out[4] == 2 && out[5] == TLSREC_CCS);
}

/* RFC 9846 4.6.3: after a key update both ends seal and open under
 * generation N+1, and a generation-N record no longer opens. */
static void test_tlsrec_ku_round_trip(void) {
  u8         sw[32] = {7}, sr[32] = {7}, out[2][64], buf[64], type;
  wired_obuf ob[2] = {{out[0], 64, 0}, {out[1], 64, 0}};
  tlsrec_dir w, r;
  wired_span c;
  tlsrec_keys(&w, sw);
  tlsrec_keys(&r, sr);
  CHECK(tlsrec_seal(&w, TLSREC_APPDATA, wired_span_of(sw, 20), &ob[0]) > 0);
  tlsrec_ku_next(&w, sw);
  CHECK(tlsrec_seal(&w, TLSREC_APPDATA, wired_span_of(sr, 20), &ob[1]) > 0);
  CHECK(tlsrt_open(&r, out[0], ob[0].len, buf, &type, &c));
  tlsrec_ku_next(&r, sr);
  CHECK(tlsrec_open(&r, wired_mspan_of(out[1], ob[1].len), &type, &c));
  CHECK(type == TLSREC_APPDATA && c.n == 20 && c.p[0] == 7);
  r.seq = 0; /* the generation-0 record at its own sequence number */
  CHECK(!tlsrt_open(&r, out[0], ob[0].len, buf, &type, &c));
}

void test_tlsrec(void) {
  test_tlsrec_ku_round_trip();
  test_tlsrec_rfc8448_server_hs_record();
  test_tlsrec_rfc8448_client_fin_record();
  test_tlsrec_rfc8448_app_records();
  test_tlsrec_oversize();
  test_tlsrec_inner_limits();
  test_tlsrec_seal_limit();
  test_tlsrec_open_past_seal_limit();
  test_tlsrec_all_zero_inner();
  test_tlsrec_bad_tag();
  test_tlsrec_ccs_passthrough();
}
