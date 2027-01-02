#include "common/bytes/util/num.h"
#include "tls/dtls/dtlsfl.h"

/* The flight's clock: RFC 9147 5.8.2, RFC 6347 4.2.4.1. */

u64 dtlsfl_timer(u64 rtt_ms) {
  return u64_max(DTLSFL_RTO_MIN, u64_min(rtt_ms + rtt_ms / 2, DTLSFL_RTO_MAX));
}

void dtlsfl_restart(dtlsfl* f, u32 rtt_ms) {
  f->rto   = rtt_ms ? dtlsfl_timer(rtt_ms) : DTLSFL_RTO;
  f->at    = 1; /* long past */
  f->fresh = 1;
}

void dtlsfl_backoff(dtlsfl* f) {
  f->rto   = f->fresh ? f->rto : u64_min(f->rto * 2, DTLSFL_RTO_MAX);
  f->fresh = 0;
}

void dtlsfl_sending(dtlsfl* f, u64 now_ms) {
  f->fresh = 0;
  f->small |= f->rounds >= DTLSFL_PATIENCE;
  f->sent_ms = f->rounds++ ? f->sent_ms : now_ms;
}

static int dtlsfl_measures(const dtlsfl* f) {
  return f->live && f->rounds == 1;
}

void dtlsfl_answered(dtlsfl* f, u64 now_ms) {
  if (dtlsfl_measures(f)) {
    f->rto = dtlsfl_timer(now_ms - f->sent_ms);
  }
  f->live = 0;
  f->at   = 0;
}
