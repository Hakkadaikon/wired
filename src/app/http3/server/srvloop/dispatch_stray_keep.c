#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* The storing half of the stray stash (dispatch_stray.c): how a frame gets
 * an entry, and what happens to its packet when there is none. */

static int  stray_same(const wired_srvloop_stray* e, const stream_frame* sf);
static usz  stray_find(const wired_srvloop* l, const stream_frame* sf);
static usz  stray_free(const wired_srvloop* l);
static int  stray_fits(const stream_frame* sf, usz k);
static void stray_put(wired_srvloop* l, usz k, const stream_frame* sf);
static int  stray_adds(const wired_srvloop_stray* e, const stream_frame* sf);
static void stray_renew(wired_srvloop* l, usz k, const stream_frame* sf);
static void stray_store(wired_srvloop* l, usz k, const stream_frame* sf);

/* Entry e starts where sf does: sf is that frame sent again, though maybe
 * cut elsewhere (RFC 9000 13.3 resends data, not frames). */
static int stray_same(const wired_srvloop_stray* e, const stream_frame* sf) {
  return srvloop_stray_is(e, sf->stream_id) && e->offset == sf->offset;
}

/* The entry that starts where sf does, or WIRED_SRVLOOP_STRAY_MAX. */
static usz stray_find(const wired_srvloop* l, const stream_frame* sf) {
  usz k = 0;
  while (k < WIRED_SRVLOOP_STRAY_MAX && !stray_same(&l->strays.e[k], sf)) {
    k++;
  }
  return k;
}

/* The first free entry, or WIRED_SRVLOOP_STRAY_MAX when all are in use. */
static usz stray_free(const wired_srvloop* l) {
  usz k = 0;
  while (k < WIRED_SRVLOOP_STRAY_MAX && l->strays.e[k].used) {
    k++;
  }
  return k;
}

static void stray_put(wired_srvloop* l, usz k, const stream_frame* sf) {
  wired_srvloop_stray* e = &l->strays.e[k];
  e->stream_id           = sf->stream_id;
  e->offset              = sf->offset;
  e->len                 = (u16)sf->length;
  e->fin                 = sf->fin;
  l->strays.n            = (u8)(l->strays.n + !e->used);
  e->used                = 1;
  bytes_memcpy(e->data, sf->data, (usz)sf->length);
}

/* sf fits entry k: k is an entry, and the frame is no larger than one. */
static int stray_fits(const stream_frame* sf, usz k) {
  return sf->length <= WIRED_SRVLOOP_STRAY_CAP && k < WIRED_SRVLOOP_STRAY_MAX;
}

/* sf brings bytes, or the FIN, that e (same start) does not hold. */
static int stray_adds(const wired_srvloop_stray* e, const stream_frame* sf) {
  return sf->length > e->len || (sf->length == e->len && sf->fin > e->fin);
}

/* Put sf in entry k. With none free, or a frame larger than an entry, the
 * packet is marked not to be acknowledged instead (RFC 9000 13.2: only a
 * packet that is acknowledged may be given up by the peer). */
static void stray_store(wired_srvloop* l, usz k, const stream_frame* sf) {
  if (!stray_fits(sf, k)) {
    l->strays.refused = 1;
    return;
  }
  stray_put(l, k, sf);
}

/* Entry k starts where sf does: the longer of the two stays. */
static void stray_renew(wired_srvloop* l, usz k, const stream_frame* sf) {
  if (stray_adds(&l->strays.e[k], sf)) {
    stray_store(l, k, sf);
  }
}

/* Keep sf. No kept byte is ever given up: an entry is only replaced by a
 * frame that covers it. */
void srvloop_stray_keep(wired_srvloop* l, const stream_frame* sf) {
  usz k = stray_find(l, sf);
  if (k < WIRED_SRVLOOP_STRAY_MAX) {
    stray_renew(l, k, sf);
    return;
  }
  stray_store(l, stray_free(l), sf);
}

/* RFC 9000 13.2: the packet just dispatched may be acknowledged -- none of
 * its frames was refused by the stash. Clears the mark for the next packet.
 */
int srvloop_stray_ackable(wired_srvloop* l) {
  int ok            = !l->strays.refused;
  l->strays.refused = 0;
  return ok;
}
