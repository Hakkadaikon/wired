#include "app/webrtc/srtp/srtp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"

/* AES-CM with HMAC-SHA1 (RFC 3711 4.1.1, 4.2). */

static void srtp_cm_crypt(const srtp_keys* k, const srtp_job* j) {
  u8 iv[16];
  srtp_iv(k, j, 4, iv);
  srtp_cm_xor(&k->enc, iv, j->p + j->hdr, j->n - j->hdr);
}

/* RFC 3711 4.2: the tag covers the packet and the ROC. */
static void srtp_cm_mac(const srtp_keys* k, const srtp_job* j, u8 mac[20]) {
  u8 roc[4];
  be_put_be32(roc, (u32)(j->idx >> 16));
  hmac_sha1_mac2(
      &k->mac, wired_span_of(j->p, j->n), wired_span_of(roc, sizeof roc), mac);
}

void srtp_cm_seal(const srtp_keys* k, const srtp_job* j) {
  u8 mac[20];
  srtp_cm_crypt(k, j);
  srtp_cm_mac(k, j, mac);
  bytes_memcpy(j->p + j->n, mac, SRTP_CM_TAG);
}

int srtp_cm_open(const srtp_keys* k, const srtp_job* j) {
  u8 mac[20];
  srtp_cm_mac(k, j, mac);
  if (ct_diffn(mac, j->p + j->n, SRTP_CM_TAG)) {
    return 0;
  }
  srtp_cm_crypt(k, j);
  return 1;
}

/* RFC 3711 3.4: SRTCP is packet || E, index || tag, the tag over all that
 * precedes it and no ROC. */
static void srtcp_cm_mac(const srtp_keys* k, const srtp_job* j, u8 mac[20]) {
  hmac_sha1_mac2(
      &k->mac, wired_span_of(j->p, j->n + 4), wired_span_of(0, 0), mac);
}

void srtcp_cm_seal(const srtp_keys* k, const srtp_job* j) {
  u8 mac[20];
  srtp_cm_crypt(k, j);
  be_put_be32(j->p + j->n, j->eflag | (u32)j->idx);
  srtcp_cm_mac(k, j, mac);
  bytes_memcpy(j->p + j->n + 4, mac, SRTP_CM_TAG);
}

int srtcp_cm_open(const srtp_keys* k, const srtp_job* j) {
  u8 mac[20];
  srtcp_cm_mac(k, j, mac);
  if (ct_diffn(mac, j->p + j->n + 4, SRTP_CM_TAG)) {
    return 0;
  }
  if (j->eflag) {
    srtp_cm_crypt(k, j);
  }
  return 1;
}
