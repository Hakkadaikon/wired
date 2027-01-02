#include "app/webrtc/rtp/rtp.h"
#include "app/webrtc/srtp/srtp_impl.h"
#include "common/bytes/util/be.h"

/* The receiving side (RFC 3711 3.3, 3.4). */

/* RFC 3711 3.3 step 5, before any cryptography: the index exists and is
 * not a replay. */
static int srtp_rx_fresh(srtp* s, const srtp_win* w, u64 idx) {
  int ok = idx != SRTP_IDX_NONE && srtp_win_fresh(w, idx);
  s->replayed += !ok;
  return ok;
}

static int srtp_rx_ready(
    srtp* s, const srtp_stream* st, const srtp_win* w, u64 idx) {
  return srtp_has_room(s, st) && srtp_rx_fresh(s, w, idx);
}

/* The tag check's verdict, counted. */
static int srtp_rx_auth(srtp* s, int ok) {
  s->auth_fail += !ok;
  return ok;
}

static int srtp_can_open(const srtp_xf* xf, usz n, usz min) {
  return xf && n >= min + xf->tag_n;
}

static int srtp_rtp_ready(srtp* s, const srtp_stream* st, const srtp_job* j) {
  return j->hdr && srtp_rx_ready(s, st, srtp_win_rtp(st), j->idx);
}

/* Pick the packet's stream and index, verify, decrypt, and only then move
 * the state (RFC 3711 3.3 steps 2-7). */
static int srtp_open_job(srtp* s, const srtp_xf* xf, srtp_job* j) {
  srtp_stream* st = srtp_find(s, j->ssrc);
  j->idx          = srtp_index(srtp_win_rtp(st), be_get_be16(j->p + 2));
  if (!srtp_rtp_ready(s, st, j) || !srtp_rx_auth(s, xf->open(&s->rtp, j))) {
    return 0;
  }
  srtp_win_add(&srtp_store(s, st, j->ssrc)->rtp, j->idx);
  return 1;
}

int srtp_unprotect(srtp* s, u8* pkt, usz* len) {
  const srtp_xf* xf = srtp_xf_of(s->profile);
  if (!srtp_can_open(xf, *len, RTP_FIXED_HDR)) {
    return 0;
  }
  usz      n = *len - xf->tag_n;
  srtp_job j = {
      pkt, n, rtp_hdr_len(wired_span_of(pkt, n)), be_get_be32(pkt + 8), 0, 0};
  if (!srtp_open_job(s, xf, &j)) {
    return 0;
  }
  *len = n;
  return 1;
}

static int srtcp_open_job(srtp* s, const srtp_xf* xf, srtp_job* j) {
  srtp_stream* st = srtp_find(s, j->ssrc);
  if (!srtp_rx_ready(s, st, srtp_win_rtcp(st), j->idx) ||
      !srtp_rx_auth(s, xf->open_rtcp(&s->rtcp, j))) {
    return 0;
  }
  srtp_win_add(&srtp_store(s, st, j->ssrc)->rtcp, j->idx);
  return 1;
}

int srtcp_unprotect(srtp* s, u8* pkt, usz* len) {
  const srtp_xf* xf = srtp_xf_of(s->profile);
  if (!srtp_can_open(xf, *len, SRTCP_HDR + 4)) {
    return 0;
  }
  u32      word = be_get_be32(pkt + *len - xf->word_off);
  usz      n    = *len - 4 - xf->tag_n;
  srtp_job j    = {
      pkt,           n, SRTCP_HDR, be_get_be32(pkt + 4), word & SRTCP_IDX_MAX,
      word & SRTCP_E};
  if (!srtcp_open_job(s, xf, &j)) {
    return 0;
  }
  *len = n;
  return 1;
}
