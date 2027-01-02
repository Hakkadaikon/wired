#include "app/webrtc/sctp/sctp_impl.h"

static void sctp_tcb_tx(sctp* s, u32 tsn) {
  sctp_tx_reset(s);
  s->tx_tsn  = tsn;
  s->tx_cum  = tsn - 1;
  s->tx_adv  = tsn - 1;
  s->fwd_at  = 0;
  s->fwd_due = 0;
  s->flight  = 0;
  s->nrtx    = 0;
  s->last_tx = 0;
  s->idle_at = 0;
}

static void sctp_tcb_rtt(sctp* s) {
  s->srtt8   = 0;
  s->rttvar4 = 0;
  s->rto     = SCTP_RTO_INITIAL;
  s->rtt_at  = 0;
  s->errors  = 0;
}

static void sctp_tcb_rst(sctp* s, u32 tsn) {
  s->nstrm       = 0;
  s->rst_seq     = tsn;
  s->rst_sent    = 0;
  s->rst_waiting = 0;
  s->rst_due     = 0;
  s->ask         = SCTP_ASK_NONE;
}

void sctp_tcb_ours(sctp* s, u32 tag, u32 tsn) {
  s->my_tag   = tag;
  s->my_itsn  = tsn;
  s->peer_tag = 0;
  s->peer0    = 0;
  for (usz i = 0; i < SCTP_TIMERS; i++) {
    s->tm[i] = 0;
  }
  sctp_tcb_tx(s, tsn);
  sctp_tcb_rtt(s);
  sctp_tcb_rst(s, tsn);
  sctp_pm_reset(s);
  sctp_cc_init(s);
}

static void sctp_tcb_rx(sctp* s, u32 tsn) {
  s->rx_cum  = tsn - 1;
  s->rx_hi   = tsn - 1;
  s->ndup    = 0;
  s->rx_pkts = 0;
  s->sack    = SCTP_SACK_NONE;
  s->rx_any  = 0;
  s->rx_adv  = SCTP_RWND;
  bytes_memset(s->rx_map, 0, sizeof s->rx_map);
  sctp_rxq_reset(s);
}

/* RFC 8260 2.3.1: each kind of data has its own FORWARD TSN. */
static void sctp_tcb_exts(sctp* s, u32 ext) {
  s->idata    = (ext & SCTP_X_IDATA) != 0;
  s->peer_fwd = (ext & (s->idata ? SCTP_X_IFWD : SCTP_X_FWD)) != 0;
  s->peer_rst = (ext & SCTP_X_RST) != 0;
  s->peer0    = s->cfg.zero_csum && (ext & SCTP_X_ZERO);
}

void sctp_tcb_peer(sctp* s, const sctp_peer* p) {
  s->peer_tag    = p->tag;
  s->rwnd        = p->rwnd;
  s->out_streams = p->out;
  s->in_streams  = p->in;
  sctp_tcb_exts(s, p->ext);
  s->rst_peer   = p->tsn;
  s->rst_res[0] = SCTP_R_BAD_SEQ;
  s->rst_res[1] = SCTP_R_BAD_SEQ;
  s->rst_used   = (sctp_quota){0};
  s->fwd_used   = (sctp_quota){0};
  s->evict_used = (sctp_quota){0};
  s->defer      = 0;
  sctp_tcb_rx(s, p->tsn);
}
