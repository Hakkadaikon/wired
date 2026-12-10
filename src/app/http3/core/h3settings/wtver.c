#include "app/http3/core/h3settings/wtver.h"

#include "app/http3/core/h3/frame.h" /* H3_FRAME_UNEXPECTED, H3_FRAME_ERROR */
#include "app/http3/core/h3settings/settings_build.h"

/* draft-ietf-webtrans-http3-17 7.1: client SETTINGS ids naming a draft. */
static const struct {
  u64 id;
  u8  bit;
} wtver_ids[] = {
    {H3_SETTINGS_WT_ENABLED_D17, WTVER_SEEN_D17},
    {H3_SETTINGS_WT_ENABLED_D16, WTVER_SEEN_D16},
    {H3_SETTINGS_WT_DRAFT02, WTVER_SEEN_D07},
    {H3_SETTINGS_WT_MAX_SESSIONS, WTVER_SEEN_D07},
};

u8 wtver_seen_bit(u64 id) {
  for (usz i = 0; i < sizeof wtver_ids / sizeof wtver_ids[0]; i++) {
    if (wtver_ids[i].id == id) {
      return wtver_ids[i].bit;
    }
  }
  return 0;
}

u8 wtver_select(u8 seen) {
  static const u8 pick[8] = {WTVER_D17, WTVER_D17, WTVER_D16, WTVER_D17,
                             WTVER_D07, WTVER_D17, WTVER_D16, WTVER_D17};
  return pick[seen & 7];
}

u16 wtver_signal_error(u8 draft) {
  static const u16 code[4] = {
      H3_FRAME_UNEXPECTED, H3_FRAME_ERROR, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED};
  return code[draft & 3];
}
