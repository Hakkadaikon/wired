#include "app/webrtc/sctp/sctp_impl.h"

/* The retransmission timeout: RFC 9260 6.3.1. */

static void sctp_rto_set(sctp* s) {
  u64 rto = s->srtt8 / 8 + s->rttvar4;
  s->rto  = u64_min(u64_max(rto, SCTP_RTO_MIN), SCTP_RTO_MAX);
}

/* 6.3.1, with the clock granularity of 1 ms as floor of both. */
void sctp_rtt_sample(sctp* s, u64 ms) {
  ms = u64_max(ms, 1);
  if (!s->srtt8) {
    s->srtt8   = 8 * ms;
    s->rttvar4 = 2 * ms;
  } else {
    s->rttvar4 += u64_absdiff(s->srtt8 / 8, ms) - s->rttvar4 / 4;
    s->srtt8 += ms - s->srtt8 / 8;
  }
  s->rttvar4 = u64_max(s->rttvar4, 4);
  sctp_rto_set(s);
}
