#include "app/webrtc/peer/rtcpeer_impl.h"

/* The end of a generation. */

/* The session keys, the ICE passwords, the SCTP cookie key and every address
 * and counter of the old peer go; what stays in the packet store is
 * overwritten or never read (each ring starts empty). last has counts only. */
static void rtcpeer_wipe(rtcpeer* p) {
  bytes_wipe(&p->g, sizeof p->g);
  bytes_wipe(&p->dc, sizeof p->dc);
  bytes_wipe(&p->cc, sizeof p->cc);
}

/* Most specific first: each needs the layer that carries the next. */
static void rtcpeer_goodbye(rtcpeer* p) {
  rtcpeer_rtcp_bye(p);
  rtcpeer_data_bye(p);
  rtcpeer_dtls_bye(p);
}

void rtcpeer_forget(rtcpeer* p) {
  rtcpeer_wipe(p);
  p->used = 0;
  p->age++;
}

void rtcpeer_finish(rtcpeer* p) {
  const wired_rtc_cb cb = p->r->cfg.cb;
  usz                id = rtcpeer_id(p);
  p->busy++; /* goodbyes may call back */
  rtcpeer_goodbye(p);
  p->busy--;
  rtcpeer_forget(p);
  cb.on_gone(cb.ctx, id);
}
