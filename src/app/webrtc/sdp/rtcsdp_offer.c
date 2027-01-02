#include "app/webrtc/sdp/rtcsdp_impl.h"

/* Which sections of an offer are taken: one BUNDLE group over one transport
 * (RFC 9143 7.3, RFC 9429 5.3.1). */

rtcsdp_lvl* rtcsdp_cur_lvl(rtcsdp_parse* p) { return &p->lvl[p->cur]; }

rtcsdp_media* rtcsdp_cur_media(rtcsdp_parse* p) {
  return p->cur ? &p->o->m[p->cur - 1] : &p->def;
}

/* The section whose a=mid is mid, or -1. */
static int rtcsdp_by_mid(const rtcsdp_offer* o, wired_span mid) {
  for (usz i = 0; i < o->n; i++) {
    if (wired_span_eq(o->m[i].mid, mid)) {
      return (int)i;
    }
  }
  return -1;
}

static int rtcsdp_mid_first(const rtcsdp_offer* o, usz i) {
  wired_span mid = o->m[i].mid;
  return !mid.n || rtcsdp_by_mid(o, mid) == (int)i;
}

static int rtcsdp_mids_unique(const rtcsdp_offer* o) {
  usz i = 0;
  while (i < o->n && rtcsdp_mid_first(o, i)) {
    i++;
  }
  return i == o->n;
}

/* One pass: a group may be as long as an offer. */
u32 rtcsdp_members(const rtcsdp_offer* o, wired_span group) {
  usz off = 0;
  u32 set = 0;
  while (off < group.n) {
    int i = rtcsdp_by_mid(o, rtcsdp_word(group, &off));
    set |= (u32)(i >= 0) << (i & 31);
  }
  return set;
}

/* Port 0 disables a section, unless it is a=bundle-only (RFC 9143 6). */
static int rtcsdp_enabled(const rtcsdp_lvl* l) {
  return l->port || l->bundle_only;
}

/* Exactly one format, and a port that wants an association (RFC 8841 4.3,
 * 10.3). */
static int rtcsdp_data_ok(const rtcsdp_lvl* l, const rtcsdp_media* m) {
  return m->kind == RTCSDP_DATA && l->sctp_port &&
         wired_span_eq_cstr(m->fmts, "webrtc-datachannel");
}

static int rtcsdp_codec_ok(const rtcsdp_lvl* l, const rtcsdp_media* m) {
  return rtcsdp_is_rtp(m) && l->pt_at != 255;
}

static int rtcsdp_mid_ok(const rtcsdp_media* m) {
  return m->mid.n - 1 < RTCSDP_MID_MAX;
}

static int rtcsdp_usable(const rtcsdp_parse* p, usz i) {
  const rtcsdp_lvl*   l = &p->lvl[i + 1];
  const rtcsdp_media* m = &p->o->m[i];
  return rtcsdp_enabled(l) && rtcsdp_mid_ok(m) &&
         (rtcsdp_data_ok(l, m) | rtcsdp_codec_ok(l, m));
}

/* a=rtcp-mux-only without a=rtcp-mux (RFC 9429 5.8.3), or a data section
 * without a=sctp-port (RFC 8841 5.1). */
static int rtcsdp_contradicts(const rtcsdp_lvl* l, const rtcsdp_media* m) {
  return (l->mux_only & !l->mux) | (m->kind == RTCSDP_DATA && !l->has_sctp);
}

static int rtcsdp_sections(rtcsdp_parse* p) {
  u32 in = rtcsdp_members(p->o, p->group);
  for (usz i = 0; i < p->o->n; i++) {
    if (rtcsdp_contradicts(&p->lvl[i + 1], &p->o->m[i])) {
      return 0;
    }
    p->o->m[i].ok = (u8)(in >> i & (u32)rtcsdp_usable(p, i));
  }
  return 1;
}

/* Section i can carry the transport: a port of its own, and RTCP on it (RFC
 * 9143 7.3.1, 9.3). */
static int rtcsdp_carries(const rtcsdp_lvl* l, const rtcsdp_media* m) {
  return m->ok && l->port && (l->mux | !rtcsdp_is_rtp(m));
}

static int rtcsdp_can_tag(const rtcsdp_parse* p, int i) {
  return i >= 0 && rtcsdp_carries(&p->lvl[i + 1], &p->o->m[i]);
}

/* The tagged section: the group's first that can carry the transport. */
static int rtcsdp_tag(rtcsdp_parse* p) {
  usz off = 0;
  while (off < p->group.n) {
    int i = rtcsdp_by_mid(p->o, rtcsdp_word(p->group, &off));
    if (rtcsdp_can_tag(p, i)) {
      p->o->tag = (u8)i;
      return rtcsdp_transport(p, (usz)i);
    }
    p->o->tag_moved = 1;
  }
  return 0;
}

static int rtcsdp_decide(rtcsdp_parse* p) {
  return rtcsdp_mids_unique(p->o) && rtcsdp_sections(p) && rtcsdp_tag(p);
}

static int rtcsdp_read(rtcsdp_parse* p) {
  return p->sdp.n <= RTCSDP_OFFER_MAX && rtcsdp_lines(p) && rtcsdp_decide(p);
}

int rtcsdp_parse_offer(wired_span sdp, rtcsdp_offer* o) {
  rtcsdp_parse p = {.o = o, .sdp = sdp, .def = {.dir = RTCSDP_SENDRECV}};
  *o             = (rtcsdp_offer){.ice_pacing = 50};
  if (!rtcsdp_read(&p)) {
    return 0;
  }
  rtcsdp_settle_all(&p);
  return 1;
}
