/* Who is in the room (rtc/chatrtc_rep.c dispatches here): NAMESPACE and
 * NAMESPACE_DONE set the announced tracks of the other participants. */
#include "app/moqt/ver/moqver.h"
#include "common/bytes/text/text.h"
#include "moqt_chat/server/rtc/chatrtc_impl.h"

/* The video kind a suffix's second field names, CHATRTC_KINDS for any
 * other. */
static usz chatrtc_video_kind(wired_span name) {
  for (usz k = CHATRTC_CAMERA; k < CHATRTC_KINDS; k++) {
    if (wired_span_eq_cstr(name, chatrtc_tracks[k].suffix + 1)) {
      return k;
    }
  }
  return CHATRTC_KINDS;
}

/* The track kind a namespace suffix "<id>[/camera|/screen]" announces
 * (<id> alone: chat and audio), CHATRTC_KINDS for any other. */
static usz chatrtc_suffix_kind(const moqctl_ns* ns) {
  if (ns->n == 2) {
    return chatrtc_video_kind(ns->fields[1]);
  }
  return ns->n == 1 ? CHATRTC_CHAT : CHATRTC_KINDS;
}

/* The mate an id names, or 0: one's own and unknown ones. */
static chatrtc_mate* chatrtc_mate_of(chatrtc_sess* s, wired_span id) {
  for (usz j = 0; j < CHATRTC_MATES; j++) {
    u8 want[5] = {'u', 's', 'e', 'r', (u8)('1' + chatrtc_mate_id(s, j))};
    if (bytes_span_eq(id, wired_span_of(want, sizeof want))) {
      return &s->mate[j];
    }
  }
  return 0;
}

/* The tracks of kind's announcement begin anew: what runs is cancelled by
 * the next step, refusals are forgotten. */
static void chatrtc_mate_anew(chatrtc_mate* m, usz kind, int on) {
  usz last = kind == CHATRTC_CHAT ? CHATRTC_AUDIO : kind;
  m->here  = (u8)((m->here & ~(1u << kind)) | (unsigned)on << kind);
  for (usz k = kind; k <= last; k++) {
    m->sub[k].stale  = m->sub[k].st != CHATRTC_SUB_FREE;
    m->sub[k].tries  = 0;
    m->sub[k].nofill = 0;
    m->sub[k].due_ms = 0;
  }
}

static void chatrtc_presence(chatrtc_tgt* t, const moqctl_ns* ns, int on) {
  usz           kind = chatrtc_suffix_kind(ns);
  chatrtc_mate* m    = chatrtc_mate_of(t->s, ns->fields[0]);
  if (m && kind < CHATRTC_KINDS) {
    chatrtc_mate_anew(m, kind, on);
  }
}

static void chatrtc_rep_presence(chatrtc_tgt* t, wired_span body, int on) {
  moqctl_ns ns  = {0};
  usz       off = 0;
  if (moqctl_ns_take(body, &off, &ns) != MOQCTL_OK) {
    chatrtc_bad(t->s);
    return;
  }
  chatrtc_presence(t, &ns, on);
}

void chatrtc_rep_ns(chatrtc_tgt* t, wired_span body) {
  chatrtc_rep_presence(t, body, 1);
}

void chatrtc_rep_ns_done(chatrtc_tgt* t, wired_span body) {
  chatrtc_rep_presence(t, body, 0);
}
