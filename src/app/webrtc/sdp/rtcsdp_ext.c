#include "app/webrtc/sdp/rtcsdp_impl.h"

/* a=extmap (RFC 8285 5 to 7): the MID and the transport-wide sequence number
 * are used. */

/* IDs of the one-byte header (RFC 8285 4.2). */
#define RTCSDP_EXT_MAX 14

/* An offer with more extensions than IDs, or with alternatives, uses these
 * (RFC 8285 7). */
static int rtcsdp_ext_extended(u64 n) { return n - 4096 <= 4351 - 4096; }

static u8 rtcsdp_ext_short(u64 n) { return n <= RTCSDP_EXT_MAX ? (u8)n : 0; }

/* mid_ext for an offered ID, 0 = not usable. */
static u8 rtcsdp_ext_as(u64 n) {
  if (rtcsdp_ext_extended(n)) {
    return RTCSDP_EXT_REMAP;
  }
  return rtcsdp_ext_short(n);
}

/* The extension name, in the one direction-less form. */
static int rtcsdp_ext_is(wired_span id, wired_span uri, const char* name) {
  return bytes_find(id, 0, '/') == id.n &&
         wired_span_eq_cstr(rtcsdp_before(uri, ' '), name);
}

static int rtcsdp_ext_id(wired_span id, u64* n) {
  return rtcsdp_num(rtcsdp_before(id, '/'), 65535, n) && *n;
}

/* The last usable ID of an extension holds. */
static void rtcsdp_ext_keep(u8* at, u8 id) { *at = id ? id : *at; }

static void rtcsdp_ext_take(
    rtcsdp_media* m, wired_span id, wired_span uri, u64 n) {
  if (rtcsdp_ext_is(id, uri, RTCSDP_MID_URI)) {
    rtcsdp_ext_keep(&m->mid_ext, rtcsdp_ext_as(n));
  }
  if (rtcsdp_ext_is(id, uri, RTCSDP_TCC_URI)) {
    rtcsdp_ext_keep(&m->tcc_ext, rtcsdp_ext_short(n));
  }
}

int rtcsdp_take_extmap(rtcsdp_parse* p, wired_span v) {
  wired_span id  = rtcsdp_before(v, ' ');
  wired_span uri = rtcsdp_after(v, ' ');
  u64        n   = 0;
  int        ok  = rtcsdp_ext_id(id, &n);
  p->ext_used |= (u16)(1u << u64_min(n, 15));
  rtcsdp_ext_take(rtcsdp_cur_media(p), id, uri, n);
  return ok && uri.n;
}

/* The lowest ID no extension of the offer has, 0 = none. */
static u8 rtcsdp_ext_free(u16 used) {
  u32 left = ~(u32)used & ((2u << RTCSDP_EXT_MAX) - 2);
  u8  id   = 0;
  while (left && !(left >> id & 1)) {
    id++;
  }
  return id;
}

/* All sections share one ID space (RFC 8285 7). */
void rtcsdp_ext_settle(rtcsdp_parse* p) {
  u8 id = rtcsdp_ext_free(p->ext_used);
  for (usz i = 0; i < p->o->n; i++) {
    rtcsdp_media* m = &p->o->m[i];
    m->mid_ext      = m->mid_ext == RTCSDP_EXT_REMAP ? id : m->mid_ext;
  }
}

static int rtcsdp_ext_usable(const rtcsdp_media* m) {
  return (m->fb & RTCSDP_FB_TCC) != 0 && m->tcc_ext != m->mid_ext;
}

void rtcsdp_ext_pair(rtcsdp_media* m) {
  m->tcc_ext *= (u8)rtcsdp_ext_usable(m);
  m->fb &= (u8)(m->tcc_ext ? RTCSDP_FB_ALL : RTCSDP_FB_ALL - RTCSDP_FB_TCC);
}
