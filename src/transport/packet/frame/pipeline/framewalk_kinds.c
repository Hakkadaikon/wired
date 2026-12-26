#include "transport/packet/frame/frame/dispatch.h"
#include "transport/packet/frame/pipeline/framewalk.h"

_Static_assert(FK_KIND_COUNT <= 32, "a kind mask is a u32");

/* RFC 9000 13.2: the kinds that do not elicit an ACK. */
#define FRAMEWALK_NON_ELICITING                          \
  (1u << FK_PADDING | 1u << FK_ACK | 1u << FK_PATH_ACK | \
   1u << FK_CONNECTION_CLOSE)
/* RFC 9000 9.1: the probing frame kinds; PATH_NEW_CONNECTION_ID extends
 * NEW_CONNECTION_ID (RFC 10069 4.4). */
#define FRAMEWALK_PROBING                                                    \
  (1u << FK_PADDING | 1u << FK_NEW_CONNECTION_ID | 1u << FK_PATH_CHALLENGE | \
   1u << FK_PATH_RESPONSE | 1u << FK_PATH_NEW_CONNECTION_ID)

int framewalk_kinds_ack_eliciting(u32 kinds) {
  return (kinds & ~FRAMEWALK_NON_ELICITING) != 0;
}

int framewalk_kinds_non_probing(u32 kinds) {
  return (kinds & ~FRAMEWALK_PROBING) != 0;
}

int framewalk_ack_eliciting(wired_span pl) {
  return framewalk_kinds_ack_eliciting(framewalk_kinds(pl));
}

int framewalk_non_probing(wired_span pl) {
  return framewalk_kinds_non_probing(framewalk_kinds(pl));
}

u32 framewalk_kinds(wired_span pl) {
  framewalk      it;
  framewalk_item fr;
  u32            kinds = 0;
  framewalk_init(&it, pl.p, pl.n);
  while (framewalk_next(&it, &fr)) {
    kinds |= 1u << frame_classify(fr.type);
  }
  return kinds;
}

wired_span framewalk_before_mp(wired_span pl) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, pl.p, pl.n);
  while (framewalk_next(&it, &fr)) {
    if (frame_classify(fr.type) >= FK_PATH_ACK) {
      return wired_span_of(pl.p, (usz)(fr.start - pl.p));
    }
  }
  return pl;
}
