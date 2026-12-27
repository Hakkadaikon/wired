#include "app/http3/server/srvloop/dispatch_impl.h"

/* RFC 9000 19.9: scan this payload for MAX_DATA frames, mirroring
 * srvloop_gather_stream_closes' shape for a different frame kind. Returns 1 if
 * any was seen. */
int srvloop_gather_max_data(wired_srvloop* l, const u8* payload, usz len) {
  framewalk      it;
  framewalk_item fr;
  int            seen = 0;
  framewalk_init(&it, payload, len);
  while (framewalk_next(&it, &fr)) {
    if (frame_classify(fr.type) != FK_MAX_DATA) {
      continue;
    }
    seen = 1;
    srvloop_gather_one_max_data(l, wired_span_of(fr.start, fr.remaining));
  }
  return seen;
}

/* Index of stream_id's existing slot in l's this-step MAX_STREAM_DATA
 * latch, or -1 if it has none yet. */
static int max_stream_data_slot_for(const wired_srvloop* l, u64 stream_id) {
  for (usz i = 0; i < l->max_stream_data_n; i++) {
    if (l->max_stream_data_stream_id[i] == stream_id) {
      return (int)i;
    }
  }
  return -1;
}

/* RFC 9000 19.10: latch (stream_id, value) into its own slot -- a repeat
 * stream_id this step overwrites its existing slot (only the newest value
 * for a given stream matters); a new one takes the next free slot, silently
 * dropped if every slot is already used (WIRED_SRVLOOP_MAX_STREAMS already
 * bounds how many distinct request streams this connection reassembles at
 * once, so more distinct MAX_STREAM_DATA targets than that in one step
 * cannot happen). The caller (srvrun.c) resolves which resp[] slot each
 * stream_id belongs to and raises that slot's own running credit, never
 * lowering it (RFC 9000 4.1). */
/* stream_id's slot: its existing one (max_stream_data_slot_for), else a
 * freshly claimed one, else -1 once every slot is already used. */
static int max_stream_data_slot(wired_srvloop* l, u64 stream_id) {
  int i = max_stream_data_slot_for(l, stream_id);
  if (i >= 0) {
    return i;
  }
  if (l->max_stream_data_n >= WIRED_SRVLOOP_MAX_STREAMS) {
    return -1;
  }
  i                               = (int)l->max_stream_data_n++;
  l->max_stream_data_stream_id[i] = stream_id;
  return i;
}

static void gather_one_max_stream_data(wired_srvloop* l, wired_span frame) {
  stream_data_frame f;
  int               i;
  if (max_stream_data_decode(frame.p, frame.n, &f) == 0) {
    return;
  }
  i = max_stream_data_slot(l, f.stream_id);
  if (i >= 0) {
    l->max_stream_data_value[i] = f.value;
  }
}

/* RFC 9000 19.10: scan this payload for MAX_STREAM_DATA frames. Returns 1 if
 * any was seen. */
int srvloop_gather_max_stream_data(
    wired_srvloop* l, const u8* payload, usz len) {
  framewalk      it;
  framewalk_item fr;
  int            seen = 0;
  framewalk_init(&it, payload, len);
  while (framewalk_next(&it, &fr)) {
    if (frame_classify(fr.type) != FK_MAX_STREAM_DATA) {
      continue;
    }
    seen = 1;
    gather_one_max_stream_data(l, wired_span_of(fr.start, fr.remaining));
  }
  return seen;
}

/* RFC 9000 19.4/19.5/19.8: scan this payload for RESET_STREAM/STOP_SENDING/
 * FIN-bearing STREAM frames, mirroring srvloop_gather_rx_datagrams' shape for a
 * different frame kind set. Returns 1 if any was seen this payload (whether
 * or not it was the last one latched); this deliberately does NOT gate
 * dispatch_non_request's handshake-feed fallback the way
 * srvloop_gather_request/ srvloop_gather_wt_stream/srvloop_gather_rx_datagrams
 * do, since a FIN-bearing STREAM frame is already a STREAM frame those paths
 * (or srvloop_has_stream's own check) already account for. */
int srvloop_gather_stream_closes(wired_srvloop* l, const u8* payload, usz len) {
  framewalk      it;
  framewalk_item fr;
  int            seen = 0;
  framewalk_init(&it, payload, len);
  while (framewalk_next(&it, &fr)) {
    if (srvloop_is_close_shaped(frame_classify(fr.type), fr.type)) {
      seen = 1;
    }
    srvloop_gather_one_stream_close(
        l, fr.type, wired_span_of(fr.start, fr.remaining));
    srvloop_gather_one_wt_reset(
        l, fr.type, wired_span_of(fr.start, fr.remaining));
  }
  return seen;
}
