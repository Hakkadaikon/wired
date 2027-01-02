/* Which m= section of the browser's offer is whose (rtc/chatrtc.h). Sections
 * keep their place and their number for good, and a stopped one is used again
 * (RFC 9429 5.2.2), so counting those of a kind gives each its use. */
#include "app/webrtc/sdp/rtcsdp.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* The next free use of each RTCSDP_* kind, and where its uses end. */
static const u8 chatrtc_uses_at[]  = {0, 0, CHATRTC_MATES, 0};
static const u8 chatrtc_uses_end[] = {0, CHATRTC_MATES, CHATRTC_USES, 0};

/* The browser receives on a section that is there. */
static u16 chatrtc_line_takes(const rtcsdp_media* m) {
  return m->ok && (m->dir & RTCSDP_RECV);
}

/* Section i of kind k gets its use; 0 when there is none left. */
static int chatrtc_line_put(
    chatrtc_lines* l, u8* next, const rtcsdp_media* m, usz i) {
  u8 use = next[m->kind];
  if (m->kind == RTCSDP_DATA) {
    return 1;
  }
  if (use >= chatrtc_uses_end[m->kind]) {
    return 0;
  }
  next[m->kind]++;
  l->m[use] = (u8)i;
  l->takes |= (u16)(chatrtc_line_takes(m) << use);
  return 1;
}

int chatrtc_lines_read(wired_span sdp, chatrtc_lines* out) {
  rtcsdp_offer o;
  u8           next[sizeof chatrtc_uses_at];
  int          ok = rtcsdp_parse_offer(sdp, &o);
  bytes_memcpy(next, chatrtc_uses_at, sizeof next);
  bytes_memset(out->m, 0xff, sizeof out->m);
  out->takes = 0;
  for (usz i = 0; ok && i < o.n; i++) {
    ok = chatrtc_line_put(out, next, &o.m[i], i);
  }
  return ok;
}

usz chatrtc_line_use(const chatrtc_lines* l, usz m) {
  usz k = 0;
  while (k < CHATRTC_USES && l->m[k] != m) {
    k++;
  }
  return k;
}

/* Use k has another section, or starts or stops. */
static int chatrtc_line_moved(
    const chatrtc_lines* a, const chatrtc_lines* b, usz k) {
  return (a->m[k] != b->m[k]) | (((a->takes ^ b->takes) >> k) & 1);
}

/* Whatever was sent there so far, the track starts over. */
static void chatrtc_line_reset(chatrtc_sess* s, usz k) {
  chatrtc_mate* m = &s->mate[k % CHATRTC_MATES];
  chatrtc_sub*  b = &m->sub[CHATRTC_AUDIO + k / CHATRTC_MATES];
  s->vup[0].limit = s->vup[1].limit = 0; /* to be said anew */
  b->stale                          = b->st != CHATRTC_SUB_FREE;
  b->tries                          = 0;
  b->due_ms                         = 0;
}

void chatrtc_lines_set(chatrtc_sess* s, const chatrtc_lines* l) {
  for (usz k = 0; k < CHATRTC_USES; k++) {
    if (chatrtc_line_moved(&s->line, l, k)) {
      chatrtc_line_reset(s, k);
    }
  }
  s->line = *l;
}
