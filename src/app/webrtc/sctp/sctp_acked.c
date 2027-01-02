#include "app/webrtc/sctp/sctp_impl.h"

/* What a SACK does to the association as a whole. */

void sctp_ack_progress(sctp* s, const sctp_ack* a, u32 before) {
  if (a->bytes) {
    sctp_cc_acked(s, a->bytes, before);
    s->after_to = 0;
  }
  /* 8.1; not for what was acknowledged before and taken back */
  s->errors = (a->fresh | a->advanced) ? 0 : s->errors;
}

static u32 sctp_last_sent(const sctp* s) { return s->tx_tsn - 1; }

/* 12.4: acknowledging a TSN never sent ends the association. */
int sctp_ack_forged(sctp_call* c, const sctp_ack* a) {
  if (!sctp_tsn_lt(sctp_last_sent(c->s), sctp_ack_highest(a))) {
    return 0;
  }
  sctp_fail(c, SCTP_E_PROTOCOL, wired_span_of(0, 0), SCTP_DOWN_ERROR);
  return 1;
}

void sctp_take_window(sctp* s, const sctp_ack* a) {
  s->rwnd = a->rwnd - (u32)u64_min(a->rwnd, s->flight);
  if (!a->rwnd) {
    s->errors = 0; /* 6.1: it answers while its window is shut */
  }
}

/* RFC 3758 3.5 C3: repeat FORWARD TSN at most once per round trip. */
void sctp_fwd_again(sctp_call* c) {
  sctp* s = c->s;
  if (c->now - s->fwd_at >= u64_max(s->srtt8 / 8, 200)) {
    s->fwd_due |= sctp_tsn_lt(s->tx_cum, s->tx_adv);
  }
}
