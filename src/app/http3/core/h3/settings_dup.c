#include "app/http3/core/h3/settings_dup.h"

#include "app/http3/core/h3/frame.h"
#include "app/http3/core/h3/settings_check.h"
#include "common/bytes/varint/varint.h"

void h3_settings_seen_init(h3_settings_seen* s) { s->n = 0; }

/* RFC 9114 7.2.4. 1 if id already recorded, 0 otherwise. */
static int seen(const h3_settings_seen* s, u64 id) {
  for (usz i = 0; i < s->n; i++) {
    if (s->ids[i] == id) {
      return 1;
    }
  }
  return 0;
}

int h3_settings_mark(h3_settings_seen* s, u64 id) {
  if (s->n >= H3_SETTINGS_SEEN_MAX) {
    return 1; /* untracked: 7.2.4 makes rejecting a duplicate a MAY, while
                 an unknown setting MUST be ignored, never refused */
  }
  if (seen(s, id)) {
    return 0;
  }
  s->ids[s->n++] = id;
  return 1;
}

static int h3_settings_pair_ok(h3_settings_seen* seen, u64 id, u64 v) {
  return h3_setting_allowed(id) && h3_setting_h3_datagram_value_ok(id, v) &&
         h3_settings_mark(seen, id);
}

/* One whole pair; *off moves only past a complete one, so a payload cut
 * inside a pair leaves it short of the end. */
static int h3_settings_take(wired_span p, usz* off, u64* id, u64* v) {
  usz o  = *off;
  int ok = varint_take(p, &o, id) && varint_take(p, &o, v);
  *off += (o - *off) * (usz)ok;
  return ok;
}

static u64 h3_settings_end(int ok, usz off, usz n) {
  if (!ok) {
    return H3_SETTINGS_ERROR;
  }
  return H3_FRAME_ERROR * (u64)(off != n);
}

u64 h3_settings_verdict(wired_span p) {
  h3_settings_seen seen;
  usz              off = 0;
  u64              id  = 0;
  u64              v   = 0;
  int              ok  = 1;
  h3_settings_seen_init(&seen);
  while (ok && h3_settings_take(p, &off, &id, &v)) {
    ok = h3_settings_pair_ok(&seen, id, v);
  }
  return h3_settings_end(ok, off, p.n);
}
