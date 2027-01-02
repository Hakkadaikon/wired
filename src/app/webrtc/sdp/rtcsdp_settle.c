#include "app/webrtc/sdp/rtcsdp_impl.h"

/* Which of the usable sections can share the tagged one's transport and RTP
 * session (RFC 9143 7.3, 9). */

/* One payload type with two meanings (RFC 9143 9.1.1). */
static int rtcsdp_pt_clash(const rtcsdp_media* a, const rtcsdp_media* b) {
  return a->kind != b->kind && a->pt == b->pt;
}

/* a and b cannot share the RTP session: also two profiles (RFC 9143 9.1), or
 * two IDs for the MID extension, which is read before the section is known. */
static int rtcsdp_rtp_clash(const rtcsdp_media* a, const rtcsdp_media* b) {
  return rtcsdp_pt_clash(a, b) || !wired_span_eq(a->proto, b->proto) ||
         a->mid_ext != b->mid_ext;
}

/* Two data sections would be two associations. */
static int rtcsdp_clash(const rtcsdp_media* a, const rtcsdp_media* b) {
  int rtp = rtcsdp_is_rtp(a);
  if (!a->ok | (rtp != rtcsdp_is_rtp(b))) {
    return 0;
  }
  return !rtp || rtcsdp_rtp_clash(a, b);
}

/* Section k is settled before i: the tagged one first, then in order. */
static int rtcsdp_before_i(const rtcsdp_offer* o, usz k, usz i) {
  return i != o->tag && (k < i || k == o->tag);
}

static int rtcsdp_clear(const rtcsdp_offer* o, usz k, usz i) {
  return !rtcsdp_before_i(o, k, i) || !rtcsdp_clash(&o->m[k], &o->m[i]);
}

/* Section i has RTCP on the shared port, its own a=rtcp-mux or the tagged
 * section's, and clashes with none settled before it. */
static int rtcsdp_fits(const rtcsdp_parse* p, usz i) {
  const rtcsdp_offer* o   = p->o;
  int                 mux = p->lvl[i + 1].mux | p->lvl[o->tag + 1].mux;
  int                 ok  = mux | !rtcsdp_is_rtp(&o->m[i]);
  for (usz k = 0; ok && k < o->n; k++) {
    ok = rtcsdp_clear(o, k, i);
  }
  return ok;
}

static void rtcsdp_settle(rtcsdp_parse* p, usz i) {
  const rtcsdp_lvl* l = &p->lvl[i + 1];
  rtcsdp_media*     m = &p->o->m[i];
  if (rtcsdp_is_rtp(m)) {
    rtcsdp_rescan(m, l->body);
    rtcsdp_ext_pair(m);
    rtcsdp_params(m);
    rtcsdp_limits(p, i);
    p->o->mux |= l->mux;
    m->rsize = l->rsize;
  } else {
    p->o->sctp_port = l->sctp_port;
    p->o->max_msg   = l->max_msg;
  }
}

void rtcsdp_settle_all(rtcsdp_parse* p) {
  rtcsdp_total(p);
  rtcsdp_ext_settle(p);
  for (usz i = 0; i < p->o->n; i++) {
    rtcsdp_media* m = &p->o->m[i];
    m->ok &= (u8)rtcsdp_fits(p, i);
    if (m->ok) {
      rtcsdp_settle(p, i);
    }
  }
}
