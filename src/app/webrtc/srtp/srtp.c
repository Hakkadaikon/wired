#include "app/webrtc/srtp/srtp.h"

#include "app/webrtc/rtp/rtp.h"
#include "app/webrtc/srtp/srtp_impl.h"
#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"

/* Set-up and the sending side (RFC 3711 3.3, 3.4). Receiving is in
 * srtp_open.c, streams and packet indices are in srtp_win.c, the ciphers in
 * srtp_xf.c. */

/* No packet is larger than a UDP datagram, which also keeps AES-CM far
 * below its 2^16 blocks per IV (RFC 3711 4.1.1). */
#define SRTP_DGRAM_MAX 65535

int srtp_init(srtp* s, u16 profile, const u8* key, const u8* salt) {
  const srtp_xf* xf = srtp_xf_of(profile);
  gcm_key        master;
  u8             msalt[SRTP_SALT_LEN] = {0};
  srtp_wipe(s);
  if (!xf) {
    return 0;
  }
  /* A 96-bit salt stays left-aligned, zeros after it (as libsrtp and pion
   * do; RFC 7714 11 does not say). */
  bytes_memcpy(msalt, salt, xf->salt_n);
  gcm_key_init(&master, key);
  srtp_derive(&s->rtp, &master, msalt, 0);
  srtp_derive(&s->rtcp, &master, msalt, 3);
  bytes_wipe(&master, sizeof master);
  s->profile = profile;
  return 1;
}

void srtp_wipe(srtp* s) { bytes_wipe(s, sizeof *s); }

/* Sending: only forward, never an index twice (RFC 7714 8.4), and never
 * past the last one (RFC 3711 9.2). */
static int srtp_win_next(const srtp_win* w, u64 idx, u64 max) {
  return idx <= max && srtp_win_ahead(w, idx);
}

/* A packet of n octets and extra + tag octets more fit in cap. */
static int srtp_fits(const srtp_xf* xf, usz n, usz extra, usz cap) {
  return n <= SRTP_DGRAM_MAX && cap >= n + extra + xf->tag_n;
}

static int srtp_can_seal(const srtp_xf* xf, const srtp_job* j, usz cap) {
  return xf && j->hdr && srtp_fits(xf, j->n, 0, cap);
}

/* j's packet fits and its header is whole: index it, seal it, count it. */
static int srtp_seal_job(srtp* s, const srtp_xf* xf, srtp_job* j) {
  srtp_stream* st = srtp_find(s, j->ssrc);
  j->idx          = srtp_index(srtp_win_rtp(st), be_get_be16(j->p + 2));
  if (!srtp_has_room(s, st) ||
      !srtp_win_next(srtp_win_rtp(st), j->idx, SRTP_IDX_MAX)) {
    return 0;
  }
  xf->seal(&s->rtp, j);
  srtp_win_add(&srtp_store(s, st, j->ssrc)->rtp, j->idx);
  return 1;
}

int srtp_protect(srtp* s, u8* pkt, usz* len, usz cap) {
  const srtp_xf* xf = srtp_xf_of(s->profile);
  srtp_job j = {pkt, *len, rtp_hdr_len(wired_span_of(pkt, *len)), 0, 0, 0};
  if (!srtp_can_seal(xf, &j, cap)) {
    return 0;
  }
  j.ssrc = be_get_be32(pkt + 8);
  if (!srtp_seal_job(s, xf, &j)) {
    return 0;
  }
  *len += xf->tag_n;
  return 1;
}

/* RFC 3711 3.4: the first SRTCP packet has index 0, each later one the next
 * index. */
static u64 srtcp_next_index(const srtp_win* w) {
  return w->live ? w->top + 1 : 0;
}

static int srtcp_can_seal(const srtp_xf* xf, usz n, usz cap) {
  return xf && n >= SRTCP_HDR && srtp_fits(xf, n, 4, cap);
}

static int srtcp_seal_job(srtp* s, const srtp_xf* xf, srtp_job* j) {
  srtp_stream* st = srtp_find(s, j->ssrc);
  j->idx          = srtcp_next_index(srtp_win_rtcp(st));
  if (!srtp_has_room(s, st) || j->idx > SRTCP_IDX_MAX) {
    return 0;
  }
  xf->seal_rtcp(&s->rtcp, j);
  srtp_win_add(&srtp_store(s, st, j->ssrc)->rtcp, j->idx);
  return 1;
}

int srtcp_protect(srtp* s, u8* pkt, usz* len, usz cap) {
  const srtp_xf* xf = srtp_xf_of(s->profile);
  if (!srtcp_can_seal(xf, *len, cap)) {
    return 0;
  }
  srtp_job j = {pkt, *len, SRTCP_HDR, be_get_be32(pkt + 4), 0, SRTCP_E};
  if (!srtcp_seal_job(s, xf, &j)) {
    return 0;
  }
  *len += 4 + xf->tag_n;
  return 1;
}
