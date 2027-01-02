#include "app/webrtc/sctp/sctp_impl.h"

/* The streams that have state. A stream at SSN 0 both ways with nothing
 * queued needs no entry, so all 65535 exist without one each. */

static int sctp_stream_idle(const sctp_stream* t) {
  return (t->in | t->out | t->uout | t->pend | t->fl) == 0;
}

static usz sctp_stream_index(const sctp* s, u16 sid) {
  usz i = 0;
  while (i < s->nstrm && s->strm[i].sid != sid) {
    i++;
  }
  return i;
}

sctp_stream* sctp_stream_find(const sctp* s, u16 sid) {
  usz i = sctp_stream_index(s, sid);
  return i < s->nstrm ? (sctp_stream*)&s->strm[i] : 0;
}

static usz sctp_stream_slot(const sctp* s) {
  usz i = 0;
  while (i < s->nstrm && !sctp_stream_idle(&s->strm[i])) {
    i++;
  }
  return i;
}

static sctp_stream* sctp_stream_new(sctp* s, u16 sid) {
  static const sctp_stream fresh = {0};
  usz                      i     = sctp_stream_slot(s);
  if (i == SCTP_STREAMS) {
    return 0;
  }
  s->nstrm       = (u16)u64_max(s->nstrm, i + 1);
  s->strm[i]     = fresh;
  s->strm[i].sid = sid;
  return &s->strm[i];
}

sctp_stream* sctp_stream_get(sctp* s, u16 sid) {
  sctp_stream* t = sctp_stream_find(s, sid);
  return t ? t : sctp_stream_new(s, sid);
}

void sctp_streams_flag(sctp* s, u8 with, u8 off, u8 on) {
  for (usz i = 0; i < s->nstrm; i++) {
    sctp_stream* t = &s->strm[i];
    if ((t->fl & with) == with) {
      t->fl = (u8)((t->fl & ~off) | on);
    }
  }
}
