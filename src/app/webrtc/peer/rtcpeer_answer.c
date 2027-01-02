#include "app/webrtc/peer/rtcpeer_impl.h"

/* Our side of an offer. */

static void rtcpeer_say_line(const rtcpeer* p, usz i, rtcsdp_local* l) {
  u8 dir     = p->g.line[i].dir;
  l->ssrc[i] = dir & RTCSDP_SEND ? p->g.tx[i].rtp.ssrc : 0;
  l->recv[i] = (dir & RTCSDP_RECV) != 0;
  /* written for the sections that are received only */
  l->recv_bps[i] = p->g.line[i].kind == RTCSDP_AUDIO ? p->r->cfg.audio_bps
                                                     : p->r->cfg.video_bps;
}

static void rtcpeer_say(const rtcpeer* p, rtcsdp_local* l) {
  const rtcpeer_gen* g = &p->g;
  l->sess_id           = g->sess_id;
  l->sess_ver          = g->sess_ver;
  l->ufrag             = icelite_ufrag(&g->ice);
  l->pwd               = icelite_pwd(&g->ice);
  l->cname             = wired_span_of(g->names, RTCPEER_CNAME);
  l->tls_id    = wired_span_of(g->names + RTCPEER_CNAME, RTCPEER_TLS_ID);
  l->cand_n    = (u8)p->r->cfg.addr_n;
  l->fb        = RTCPEER_FB;
  l->sctp_port = g->our_port;
  l->max_msg   = SCTP_MSG_MAX;
  bytes_memcpy(l->fp, p->r->fp, sizeof l->fp);
  bytes_memcpy(l->cand, p->r->cfg.addr, sizeof l->cand);
}

int rtcpeer_answer(const rtcpeer* p, const rtcsdp_offer* o, wired_obuf* out) {
  rtcsdp_local l;
  bytes_memset(&l, 0, sizeof l);
  rtcpeer_say(p, &l);
  for (usz i = 0; i < p->g.line_n; i++) {
    rtcpeer_say_line(p, i, &l);
  }
  return rtcsdp_write_answer(o, &l, out);
}
