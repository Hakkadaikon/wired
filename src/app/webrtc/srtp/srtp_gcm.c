#include "app/webrtc/srtp/srtp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* AEAD_AES_128_GCM (RFC 7714 8, 9). */

/* RFC 7714 8.2: header as associated data, tag after the ciphertext. */
void srtp_gcm_seal(const srtp_keys* k, const srtp_job* j) {
  u8 iv[16];
  srtp_iv(k, j, 2, iv);
  gcm_key_seal(
      &k->enc, iv, wired_span_of(j->p, j->hdr),
      wired_span_of(j->p + j->hdr, j->n - j->hdr), j->p + j->hdr);
}

int srtp_gcm_open(const srtp_keys* k, const srtp_job* j) {
  u8 iv[16];
  srtp_iv(k, j, 2, iv);
  return gcm_key_open(
      &k->enc, iv, wired_span_of(j->p, j->hdr),
      wired_span_of(j->p + j->hdr, j->n - j->hdr + GCM_TAG), j->p + j->hdr);
}

/* RFC 7714 9.2: the 8 cleartext octets and the E, index word are the
 * associated data; the word follows the tag on the wire. */
static void srtcp_gcm_aad(const srtp_job* j, u8 aad[SRTCP_HDR + 4]) {
  bytes_memcpy(aad, j->p, SRTCP_HDR);
  be_put_be32(aad + SRTCP_HDR, j->eflag | (u32)j->idx);
}

void srtcp_gcm_seal(const srtp_keys* k, const srtp_job* j) {
  u8 iv[16], aad[SRTCP_HDR + 4];
  srtp_iv(k, j, 2, iv);
  srtcp_gcm_aad(j, aad);
  gcm_key_seal(
      &k->enc, iv, wired_span_of(aad, sizeof aad),
      wired_span_of(j->p + SRTCP_HDR, j->n - SRTCP_HDR), j->p + SRTCP_HDR);
  be_put_be32(j->p + j->n + GCM_TAG, j->eflag | (u32)j->idx);
}

/* RFC 7714 9.3: nothing is encrypted, and the associated data is the packet
 * followed by the word. The word is moved over the saved tag so that the
 * two are contiguous. */
static int srtcp_gcm_open_clear(
    const srtp_keys* k, const srtp_job* j, const u8 iv[16]) {
  u8 tag[GCM_TAG], none[1];
  bytes_memcpy(tag, j->p + j->n, GCM_TAG);
  be_put_be32(j->p + j->n, (u32)j->idx);
  return gcm_key_open(
      &k->enc, iv, wired_span_of(j->p, j->n + 4), wired_span_of(tag, GCM_TAG),
      none);
}

int srtcp_gcm_open(const srtp_keys* k, const srtp_job* j) {
  u8 iv[16], aad[SRTCP_HDR + 4];
  srtp_iv(k, j, 2, iv);
  if (!j->eflag) {
    return srtcp_gcm_open_clear(k, j, iv);
  }
  srtcp_gcm_aad(j, aad);
  return gcm_key_open(
      &k->enc, iv, wired_span_of(aad, sizeof aad),
      wired_span_of(j->p + SRTCP_HDR, j->n - SRTCP_HDR + GCM_TAG),
      j->p + SRTCP_HDR);
}
