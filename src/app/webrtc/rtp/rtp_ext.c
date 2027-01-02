#include "app/webrtc/rtp/rtp.h"
#include "common/bytes/util/bytes.h"

/* Header extension elements (RFC 8285 4). */

#define RTP_EXT1_PROFILE 0xbede /* RFC 8285 4.2 */
#define RTP_EXT2_PROFILE 0x100  /* RFC 8285 4.3: the upper 12 bits */

/* One extension element: its identifier, data length and head length. */
typedef struct {
  u8  id;
  usz len;
  usz head;
} rtp_ext_el;

/* RFC 8285 4.2: 4-bit ID, 4-bit length minus one. 0 = stop: ID 15, or ID 0
 * with a length. */
static int rtp_ext1_head(wired_span e, usz off, rtp_ext_el* el) {
  u8 b     = e.p[off];
  el->id   = b >> 4;
  el->len  = (usz)(b & 15) + 1;
  el->head = 1;
  return el->id != 0 && el->id != 15;
}

/* RFC 8285 4.3: 8-bit ID (not 0 here, rtp_ext_find skipped padding), 8-bit
 * length. */
static int rtp_ext2_head(wired_span e, usz off, rtp_ext_el* el) {
  if (off + 2 > e.n) {
    return 0;
  }
  el->id   = e.p[off];
  el->len  = e.p[off + 1];
  el->head = 2;
  return 1;
}

typedef int (*rtp_ext_head)(wired_span e, usz off, rtp_ext_el* el);

/* The form the profile bits select, or 0. */
static rtp_ext_head rtp_ext_form(u16 profile) {
  if (profile == RTP_EXT1_PROFILE) {
    return rtp_ext1_head;
  }
  return profile >> 4 == RTP_EXT2_PROFILE ? rtp_ext2_head : 0;
}

/* The first octet at or after off that is not padding. */
static usz rtp_ext_skip(wired_span e, usz off) {
  while (off < e.n && e.p[off] == 0) {
    off++;
  }
  return off;
}

/* The element at or after *off; *off moves behind it. 0 = no more, or one
 * that passes the end. */
static int rtp_ext_next(
    wired_span e, rtp_ext_head head, usz* off, rtp_ext_el* el) {
  *off = rtp_ext_skip(e, *off);
  if (*off >= e.n || !head(e, *off, el)) {
    return 0;
  }
  *off += el->head + el->len;
  return *off <= e.n;
}

static int rtp_ext_scan(
    wired_span e, rtp_ext_head head, u8 id, wired_span* val) {
  rtp_ext_el el;
  for (usz off = 0; rtp_ext_next(e, head, &off, &el);) {
    if (el.id == id) {
      *val = bytes_sub(e, off - el.len, off);
      return 1;
    }
  }
  return 0;
}

int rtp_ext_find(const rtp_hdr* h, u8 id, wired_span* val) {
  rtp_ext_head head = rtp_ext_form(h->ext_profile);
  return head && rtp_ext_scan(h->ext, head, id, val);
}
