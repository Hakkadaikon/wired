#include "app/http3/server/srvloop/srvloop_impl.h"

/* RFC 9218 10 / 9218-010: mark every buffered PRIORITY_UPDATE slot free. */
void srvloop_pending_priority_reset(wired_srvloop* l) {
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_PENDING_PRIORITY; i++) {
    l->pending_priority[i].in_use = 0;
  }
}

/* An unused path on slot: every number space starts at 0 (RFC 10069 1). */
static void srvloop_path_init(srvloop_path* p, u32 slot) {
  bytes_memset(p, 0, sizeof *p);
  p->path_id = slot;
  pnspaces_recv_init(&p->ack_recv);
  ackpolicy_init(&p->app_ack_policy);
  sentmeta_init(&p->sent);
}

/* p's ACK frames that slot's packets carried are not waited for any more. */
static void srvloop_path_ackd_drop(srvloop_path* p, int slot) {
  for (usz i = 0; i < WIRED_SRVLOOP_ACKD; i++) {
    if (pnkey_on(p->ackd_pn1[i] - 1, slot)) {
      p->ackd_pn1[i] = 0;
    }
  }
}

/* RFC 9000 13.3: a lost HANDSHAKE_DONE is still owed. Named by a number no
 * packet gets, its packet counts as lost, and the confirmation is sent
 * again. */
static void srvloop_hs_done_drop(wired_srvloop* l, int slot) {
  if (pnkey_on(l->ackst.hs_done_pn1 - 1, slot)) {
    l->ackst.hs_done_pn1 = pnkey_of(slot, VARINT_MAX - 1) + 1;
  }
}

void srvloop_path_reset(wired_srvloop* l, wired_server* s, int slot) {
  for (int i = 0; i < srvloop_path_n(l); i++) {
    srvloop_path_ackd_drop(&l->path[i], slot);
  }
  srvloop_hs_done_drop(l, slot);
  srvloop_path_init(&l->path[slot], 0);
  l->ids[slot]       = (srvloop_ids){0};
  s->ku_cur_lo[slot] = ~(u64)0;
  s->ku_cur_hi[slot] = 0;
  s->spin_rx[slot]   = 0;
}

void srvloop_paths_init(wired_srvloop* l) {
  l->rxp   = 0;
  l->txp   = 0;
  l->mp_on = 0;
  for (u32 i = 0; i < WIRED_PATH_SLOTS; i++) {
    srvloop_path_init(&l->path[i], i);
  }
}

/* RFC 9000 10.1 / 12.3: no packet admitted yet at any level; RFC 9002
 * 6.2: the confirmation replay not yet paced. */
static void srvloop_init_admitted(wired_srvloop* l) {
  for (usz i = 0; i < 3; i++) {
    l->rx_admitted[i] = 0;
  }
  l->ackst.ack_first       = 0;
  l->ackst.ack_next        = 0;
  l->ackst.reconfirm_at_ms = 0;
  l->ackst.hs_done_pn1     = 0;
  l->ackst.reconfirm_n     = 0;
  l->hs_rx_elicit          = 0;
  l->ackst.rx_fresh        = 0; /* RFC 9000 21.9 progress mark */
}

/* Packet-number spaces and handshake progress. */
void srvloop_init_pn(wired_srvloop* l) {
  l->hs_tx_pn = 0;
  l->hs_acked = 0;
  srvloop_init_admitted(l);
  l->step_np_new = 0;
  l->drop_newer  = 0;
  bytes_memset(l->ids, 0, sizeof l->ids);
  l->ncid_err       = 0;
  l->ncid_malformed = 0;
  l->hs_rx_pn       = 0;
  l->hs_rx_hi       = 0;
  l->hs_rx_seen     = 0;
  l->hs_done_sent   = 0;
  l->ticket_sent    = 0;
}

/* Request dispatch and per-request stream bookkeeping. */
void srvloop_init_req(wired_srvloop* l) {
  l->on_request            = 0;
  l->req_ctx               = 0;
  l->got_request           = 0;
  l->peer_closed           = 0;
  l->peer_close_code       = 0;
  l->resp_external         = 0;
  l->peer_reset_n          = 0;
  l->peer_reset_count      = 0;
  l->req_next_id           = 0;
  l->on_body               = 0;
  l->on_body_abort         = 0;
  l->req_frame_error       = 0;
  l->req_body_released     = 0;
  l->wt_refused_n          = 0;
  l->wt_refused_overflow   = 0;
  l->wt_full.n             = 0;
  l->wt_full.uni_refused_n = 0;
}

/* The idle mark and the received codepoint. */
void srvloop_init_ecn(wired_srvloop* l) {
  l->ackst.idle_tx_ms = 0;
  l->rx_ecn           = 0;
}

/* Peer frames seen. max_data_seen_flag/streams_blocked_seen_flag/
 * path_response_seen_flag are "not reset across steps by this loop itself"
 * (see their own doc in srvloop.h) -- but that convention only holds once
 * a step has actually run and left a real 0/1 in them; init is where they
 * get their FIRST defined value, or a caller that builds a wired_srvloop by
 * struct-copy from an uninitialized local (as tests do) inherits whatever
 * garbage bit pattern was on the stack, e.g. reading
 * streams_blocked_seen_flag as nonzero and spuriously sending an
 * unrequested MAX_STREAMS. */
void srvloop_init_seen(wired_srvloop* l) {
  l->rx_datagram_n                 = 0;
  l->we_advertised_max_datagram    = 0;
  l->closed_stream_id              = 0;
  l->closed_stream_seen            = 0;
  l->closed_stream_fin             = 0;
  l->max_data_seen                 = 0;
  l->max_data_seen_flag            = 0;
  l->max_stream_data_n             = 0;
  l->streams_blocked_seen_flag     = 0;
  l->streams_blocked_uni_seen_flag = 0;
  l->max_streams_uni_seen          = 0;
  l->max_streams_uni_seen_flag     = 0;
  l->path_response_seen_flag       = 0;
}
