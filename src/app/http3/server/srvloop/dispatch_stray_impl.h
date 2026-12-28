#ifndef APP_HTTP3_SERVER_SRVLOOP_DISPATCH_STRAY_IMPL_H
#define APP_HTTP3_SERVER_SRVLOOP_DISPATCH_STRAY_IMPL_H

#include "app/http3/server/srvloop/srvloop.h"
#include "transport/packet/frame/frame/frame.h"

/* What waits for a stream's leading bytes: later frames (dispatch_stray.c)
 * and the pieces of a cut header (dispatch_head.c). */

void srvloop_stray_keep_uni(wired_srvloop* l, const stream_frame* sf);
void srvloop_stray_keep_bidi(wired_srvloop* l, const stream_frame* sf);
void srvloop_stray_adopt_uni(wired_srvloop* l, u64 stream_id);
void srvloop_stray_adopt_bidi(wired_srvloop* l, u64 stream_id);
int  srvloop_stray_is(const wired_srvloop_stray* e, u64 stream_id);
void srvloop_stray_reset(wired_srvloop* l, u64 stream_id);

/* What srvloop_head_join did with a frame. */
enum {
  SRVLOOP_HEAD_NONE,  /* not part of a cut header: take the frame as it is */
  SRVLOOP_HEAD_WAIT,  /* its bytes are kept, the header is still short */
  SRVLOOP_HEAD_JOINED /* *head is the whole header, sf the frame after it */
};
/* RFC 9000 2.2: join sf, a frame of a client stream whose kind is not known
 * yet, to the stream's leading bytes. signal is the WebTransport type of
 * its direction. *head (JOINED only) views l->heads until the next call. */
int srvloop_head_join(
    wired_srvloop* l, const stream_frame* sf, u64 signal, stream_frame* head);
/* 1 if p[0..n) holds a whole header (srvloop_head_join). */
int srvloop_head_whole(const u8* p, usz n, u64 signal);
/* 1 if stream_id ended inside the header kept of it. */
int srvloop_head_over(wired_srvloop* l, u64 stream_id);
/* dispatch_head_tab.c: client uni stream id ended without a slot. */
void srvloop_uni_end(wired_srvloop* l, u64 id);
int  srvloop_uni_discarded(const wired_srvloop* l, u64 id);
void srvloop_uni_note_in(wired_srvloop* l, u64 id);
/* dispatch_head_tab.c: stream_id's entry (0: none), a fresh one, and the
 * end of one. */
int                 srvloop_head_held(const wired_srvloop* l, u64 stream_id);
wired_srvloop_head* srvloop_head_find(wired_srvloop* l, u64 stream_id);
wired_srvloop_head* srvloop_head_claim(wired_srvloop* l, u64 stream_id);
void                srvloop_head_drop(wired_srvloop* l, wired_srvloop_head* h);

/* dispatch_wt_bidi.c: client bidi stream id has a slot and has proved to be a
 * request. */
int srvloop_req_known(const wired_srvloop* l, u64 id);
int srvloop_slot_is_wt(const wired_srvloop_stream_slot* s);

#endif
