#include "app/webrtc/sdp/rtcsdp_impl.h"

/* b= (RFC 8866 5.8) and what it allows (RFC 9429 5.10). */

static const char* const rtcsdp_bw_names[RTCSDP_BW_TYPES] = {
    "CT", "AS", "TIAS", "RS", "RR"};

static usz rtcsdp_bw_of(wired_span type) {
  usz i = 0;
  while (i < RTCSDP_BW_TYPES && !wired_span_eq_cstr(type, rtcsdp_bw_names[i])) {
    i++;
  }
  return i;
}

/* A type that is not known is ignored (RFC 8866 5.8). */
int rtcsdp_take_b(rtcsdp_parse* p, wired_span v) {
  wired_span  type = rtcsdp_before(v, ':');
  rtcsdp_lvl* l    = rtcsdp_cur_lvl(p);
  usz         i    = rtcsdp_bw_of(type);
  u64         n    = 0;
  int         ok   = rtcsdp_num(rtcsdp_after(v, ':'), (u64)-1, &n);
  if (i < RTCSDP_BW_TYPES) {
    l->bw_has |= (u8)(1u << i);
    l->bw[i] = (u32)u64_min(n, RTCSDP_BW_NONE - 1);
  }
  return ok && rtcsdp_token(type);
}

static u32 rtcsdp_bw_get(const rtcsdp_lvl* l, usz i) {
  return l->bw_has >> i & 1 ? l->bw[i] : RTCSDP_BW_NONE;
}

static u32 rtcsdp_bw_cap(u64 bps) {
  return (u32)u64_min(bps, RTCSDP_BW_NONE - 1);
}

/* kbit/s with every header, less 5% for RTCP and 50 headers of 40 octets a
 * second (RFC 9429 5.10). */
static u32 rtcsdp_tias_of(u32 as) {
  u64 bps = (u64)as * 950;
  return bps > 16000 ? rtcsdp_bw_cap(bps - 16000) : 0;
}

u64 rtcsdp_as_of(u32 bps) { return ((u64)bps + 16000 + 949) / 950; }

static u32 rtcsdp_most(const rtcsdp_lvl* l) {
  u32 tias = rtcsdp_bw_get(l, RTCSDP_BW_TIAS);
  if (tias != RTCSDP_BW_NONE || !(l->bw_has >> RTCSDP_BW_AS & 1)) {
    return tias;
  }
  return rtcsdp_tias_of(l->bw[RTCSDP_BW_AS]);
}

/* RFC 3556 2: a section's value counts before the session's. */
static u32 rtcsdp_rtcp_bw(const rtcsdp_parse* p, usz i, usz type) {
  u32 own = rtcsdp_bw_get(&p->lvl[i + 1], type);
  return own == RTCSDP_BW_NONE ? rtcsdp_bw_get(&p->lvl[0], type) : own;
}

/* b=CT of a section is ignored (RFC 9429 5.10). */
void rtcsdp_limits(rtcsdp_parse* p, usz i) {
  rtcsdp_media* m = &p->o->m[i];
  m->max_bps      = rtcsdp_most(&p->lvl[i + 1]);
  m->rs_bps       = rtcsdp_rtcp_bw(p, i, RTCSDP_BW_RS);
  m->rr_bps       = rtcsdp_rtcp_bw(p, i, RTCSDP_BW_RR);
}

/* And so is b=AS of the session. */
void rtcsdp_total(rtcsdp_parse* p) {
  u32 ct       = rtcsdp_bw_get(&p->lvl[0], RTCSDP_BW_CT);
  p->o->ct_bps = ct == RTCSDP_BW_NONE ? ct : rtcsdp_bw_cap((u64)ct * 1000);
}
