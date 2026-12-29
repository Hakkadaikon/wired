#include "app/http3/server/srvloop/dispatch_impl.h"
#include "app/http3/server/srvloop/srvloop_impl.h"

/* pkt wears a long header of the Initial type (read before header
 * protection removal: only the form/type bits, RFC 9000 17.2). */
static int srvloop_is_initial(const wired_server* s, wired_mspan pkt) {
  int level = -1;
  return pkt.n &&
         connrunner_packet_level(
             pkt.p[0], sdrv_wire_version(&s->sdrv), &level) &&
         level == LEVEL_INITIAL;
}

/* RFC 9001 4.9.1 / RFC 9000 17.2.2.1: a server discards its Initial keys
 * once it first successfully processes a Handshake packet, and stops
 * processing Initial packets from then on. */
static int srvloop_initial_dropped(
    const wired_srvloop_conn* conn, wired_mspan pkt) {
  return conn->l->hs_rx_seen && srvloop_is_initial(conn->s, pkt);
}

void srvloop_step_one(const wired_srvloop_conn* conn, wired_mspan pkt) {
  wired_srvloop*         l = conn->l;
  wired_srvloop_recv_out ro;
  wired_srvloop_recv_in  ri = {
      pkt, srvloop_app_largest_pn(l), srvloop_hs_largest_pn(l)};
  if (srvloop_initial_dropped(conn, pkt)) {
    return;
  }
  if (wired_srvloop_recv(conn->s, &ri, &ro)) {
    srvloop_step_opened(conn, &ro, pkt);
  }
}

/* The request in slot is over with its FIN. A CONNECT is not: it completes at
 * its HEADERS (RFC 9220 3) and what follows them, FIN included, may be a
 * session's. Its slot goes with the session, or with the refusal. */
static int srvloop_rearm_due(const wired_srvloop_stream_slot* slot) {
  return slot->req_fin && !srvloop_req_method_is_connect(&slot->req);
}

/* RFC 9000 2.2: re-arm every slot that answered a request this step, so the
 * next request on that stream (curl reuses stream 0 across requests)
 * reassembles from a clean buffer rather than re-triggering the finished
 * one. */
void srvloop_rearm_reqacc(wired_srvloop* l) {
  for (usz i = 0; i < l->done_n; i++) {
    wired_srvloop_stream_slot* slot = &l->streams[l->done_slots[i]];
    if (!srvloop_rearm_due(slot)) {
      continue;
    }
    slot->req_len  = 0;
    slot->req_fin  = 0;
    slot->req_done = 0;
    slot->req_over = 0;
    srvloop_body_rearm(slot);
  }
}

/* Same re-arm as srvloop_rearm_reqacc, for slots that finished incomplete (RFC
 * 9114 4.1) instead of decoding a request -- kept separate so the caller (which
 * must abort the stream before this fires, srvrun's own layer) still finds
 * req_incomplete set through the step that discovers it. */
void srvloop_rearm_incomplete(wired_srvloop* l) {
  for (usz i = 0; i < l->incomplete_n; i++) {
    wired_srvloop_stream_slot* slot = &l->streams[l->incomplete_slots[i]];
    slot->req_len                   = 0;
    slot->req_fin                   = 0;
    slot->req_done                  = 0;
    slot->req_incomplete            = 0;
    srvloop_body_rearm(slot);
  }
}

/* Same re-arm as srvloop_rearm_incomplete, for slots that finished rejected
 * outright (RFC 9114 7.2.5/7.2.8, 9114-067/9114-073) instead of merely
 * incomplete -- also clears req.frame_unexpected (via the same *req = {0} that
 * clearing req_len/req_fin/req_done leaves implicit on this SDK's other rearms
 * is NOT enough here, since frame_unexpected lives in req itself, not the
 * slot). */
void srvloop_rearm_frame_unexpected(wired_srvloop* l) {
  for (usz i = 0; i < l->frame_unexpected_n; i++) {
    wired_srvloop_stream_slot* slot = &l->streams[l->frame_unexpected_slots[i]];
    slot->req_len                   = 0;
    slot->req_fin                   = 0;
    slot->req_done                  = 0;
    slot->req                       = (wired_h3reqdrive_req){0};
    srvloop_body_rearm(slot);
  }
}
