#include "app/http3/server/srvloop/srvloop_impl.h"
#include "transport/packet/frame/frame/mpfr.h"

/* RFC 10069 4.1: PATH_ACK names the path it is for; 2.3: an ACK frame is for
 * path ID 0. */
static usz mp_ack_decode(const framewalk_item* fr, u64* id, ack_frame* f) {
  *id = 0;
  return frame_classify(fr->type) == FK_PATH_ACK
             ? mpfr_ack_decode(fr->start, fr->remaining, id, f)
             : ack_decode(fr->start, fr->remaining, f);
}

int srvloop_mp_ack_read(
    const wired_srvloop* l, const framewalk_item* fr, ack_frame* f) {
  u64 id;
  if (!mp_ack_decode(fr, &id, f)) {
    return MPATH_GONE;
  }
  return l->mp_on ? mpath_find(l->mp, id) : 0;
}
