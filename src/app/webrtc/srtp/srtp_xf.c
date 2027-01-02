#include "app/webrtc/srtp/srtp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"

/* AES-CM (RFC 3711 4.1.1), the key derivation (4.3) and the profile table.
 * The transforms are in srtp_cm.c and srtp_gcm.c. */

static void srtp_xor(u8* p, const u8* ks, usz n) {
  for (usz i = 0; i < n; i++) {
    p[i] ^= ks[i];
  }
}

/* One block after the other, without AES instructions. */
static void srtp_cm_soft(const gcm_key* k, const u8 iv[16], u8* p, usz n) {
  u8  ctr[16], ks[16];
  u16 c = be_get_be16(iv + 14);
  bytes_memcpy(ctr, iv, 16);
  for (usz off = 0; off < n; off += 16) {
    be_put_be16(ctr + 14, c++);
    aes128_encrypt(&k->aes, ctr, ks);
    srtp_xor(p + off, ks, (usz)u64_min(16, n - off));
  }
}

/* The IV's counter starts at 0 and a packet has at most 2^12 blocks, so
 * gcmx86_ctr's 32-bit count gives the same as AES-CM's 16-bit one. */
void srtp_cm_xor(const gcm_key* k, const u8 iv[16], u8* p, usz n) {
  if (gcm_key_hw(k)) {
    gcmx86_ctr(&k->x, iv, wired_span_of(p, n), p);
  } else {
    srtp_cm_soft(k, iv, p, n);
  }
}

void srtp_iv(const srtp_keys* k, const srtp_job* j, usz off, u8 iv[16]) {
  be_put_be64(iv, 0);
  be_put_be64(iv + 8, 0);
  be_put_be32(iv + off, j->ssrc);
  be_put_be16(iv + off + 4, (u16)(j->idx >> 32));
  be_put_be32(iv + off + 6, (u32)j->idx);
  for (usz i = 0; i < SRTP_SALT_LEN; i++) {
    iv[i] ^= k->salt[i];
  }
}

static const srtp_xf srtp_xfs[2] = {
    {SRTP_PROFILE_CM80, 14, SRTP_CM_TAG, 4 + SRTP_CM_TAG, srtp_cm_seal,
     srtp_cm_open, srtcp_cm_seal, srtcp_cm_open},
    {SRTP_PROFILE_GCM128, 12, GCM_TAG, 4, srtp_gcm_seal, srtp_gcm_open,
     srtcp_gcm_seal, srtcp_gcm_open}};

const srtp_xf* srtp_xf_of(u16 profile) {
  for (usz i = 0; i < 2; i++) {
    if (srtp_xfs[i].profile == profile) {
      return &srtp_xfs[i];
    }
  }
  return 0;
}

/* RFC 3711 4.3.1, 4.3.3 with key derivation rate 0: n octets of AES-CM
 * keystream under the master key, from (label || 0) XOR master salt. */
static void srtp_prf(
    const gcm_key* master, const u8 msalt[14], u8 label, wired_mspan out) {
  u8 iv[16] = {0};
  bytes_memcpy(iv, msalt, SRTP_SALT_LEN);
  iv[7] ^= label;
  bytes_memset(out.p, 0, out.n);
  srtp_cm_xor(master, iv, out.p, out.n);
}

void srtp_derive(
    srtp_keys* k, const gcm_key* master, const u8 msalt[14], u8 label) {
  u8 enc[16], auth[20];
  srtp_prf(master, msalt, label, wired_mspan_of(enc, sizeof enc));
  srtp_prf(master, msalt, (u8)(label + 1), wired_mspan_of(auth, sizeof auth));
  srtp_prf(
      master, msalt, (u8)(label + 2), wired_mspan_of(k->salt, SRTP_SALT_LEN));
  gcm_key_init(&k->enc, enc);
  hmac_sha1_key_init(&k->mac, wired_span_of(auth, sizeof auth));
  bytes_wipe(enc, sizeof enc);
  bytes_wipe(auth, sizeof auth);
}
