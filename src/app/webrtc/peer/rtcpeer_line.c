#include "app/webrtc/peer/rtcpeer_impl.h"
#include "common/bytes/util/num.h"

/* The m= sections of an offer. */

static void rtcpeer_line_limits(const rtcsdp_media* m, rtcpeer_line* l) {
  l->max_bps     = m->max_bps;
  l->rs_bps      = m->rs_bps;
  l->rr_bps      = m->rr_bps;
  l->trr_ms      = m->trr_ms;
  l->opus_bps    = m->opus_bps;
  l->opus_hz     = m->opus_hz;
  l->opus_stereo = m->opus_stereo;
  l->max_fs      = m->max_fs;
  l->max_fr      = m->max_fr;
  l->ptime       = m->ptime;
}

static void rtcpeer_line_set(const rtcsdp_media* m, rtcpeer_line* l) {
  l->kind    = m->ok ? m->kind : RTCSDP_OTHER;
  l->pt      = m->pt;
  l->fb      = rtcsdp_fb_agreed(m, RTCPEER_FB);
  l->mid_ext = m->mid_ext;
  l->tcc_ext = (u8)(l->fb & RTCSDP_FB_TCC ? m->tcc_ext : 0);
  l->mid_n   = (u8)u64_min(m->mid.n, RTCSDP_MID_MAX);
  l->ssrc_n  = m->ssrc_n;
  /* what the browser sends we receive, and the reverse */
  l->dir = (u8)((m->dir & RTCSDP_SEND) * RTCSDP_RECV |
                (m->dir & RTCSDP_RECV) / RTCSDP_RECV);
  l->dir *= (u8)rtcpeer_is_media(l);
  bytes_memcpy(l->mid, m->mid.p, l->mid_n);
  bytes_memcpy(l->ssrc, m->ssrc, m->ssrc_n * sizeof *m->ssrc);
  rtcpeer_line_limits(m, l);
}

/* Receive on a section only while there is a buffer for it. */
static void rtcpeer_line_cap(rtcpeer_line* l, usz left[4]) {
  if (!rtcpeer_receives(l)) {
    return;
  }
  if (left[l->kind]) {
    left[l->kind]--;
  } else {
    l->dir &= RTCSDP_SEND;
  }
}

/* Buffers go to the sections that have one already, then in order. */
static void rtcpeer_lines_cap(
    const rtcpeer* p, rtcpeer_line* line, usz n, usz left[4], int running) {
  for (usz i = 0; i < n; i++) {
    if (rtcpeer_receives(&p->g.line[i]) == running) {
      rtcpeer_line_cap(&line[i], left);
    }
  }
}

void rtcpeer_lines(
    const rtcpeer* p, const rtcsdp_offer* o, rtcpeer_line* line) {
  usz left[4] = {
      [RTCSDP_AUDIO] = RTCPEER_AUDIO_IN, [RTCSDP_VIDEO] = RTCPEER_VIDEO_IN};
  bytes_memset(line, 0, RTCSDP_MEDIA_MAX * sizeof *line);
  for (usz i = 0; i < o->n; i++) {
    rtcpeer_line_set(&o->m[i], &line[i]);
  }
  rtcpeer_lines_cap(p, line, o->n, left, 1);
  rtcpeer_lines_cap(p, line, o->n, left, 0);
}

void rtcpeer_pt_note(rtcpeer* p) {
  for (usz i = 0; i < p->g.line_n; i++) {
    const rtcpeer_line* l = &p->g.line[i];
    if (rtcpeer_is_media(l)) {
      p->g.pt_kind[l->pt & 127] = l->kind;
    }
  }
}
