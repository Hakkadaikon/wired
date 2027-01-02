#include "common/bytes/util/num.h"
#include "tls/dtls/dtls_impl.h"

/* What time alone brings: late ACKs, retransmission, new keys. */

/* RFC 9846 5.5: AES-GCM is good for 2^24.5 records under one key. */
#define DTLS_KEY_RECORDS ((u64)1 << 24)

static int dtls_due(u64 at, u64 now) { return at && now >= at; }

/* RFC 9147 5.8.2: double the timer, give up when it has run its longest.
 * Repetitions the client (or anyone in its name) asked for use up
 * transmissions, never the time. */
static void dtls_again(dtls_run* r) {
  dtlsfl* f = &r->d->out;
  f->rto    = u64_min(f->rto * 2, DTLSFL_RTO_MAX);
  f->at     = r->now + f->rto;
  dtls_flight(r);
}

static void dtls_retransmit(dtls_run* r) {
  dtlsfl* f = &r->d->out;
  if (!dtls_due(f->at, r->now)) {
    return;
  }
  if (f->rto >= DTLSFL_RTO_MAX) {
    dtls_wipe(r->d, DTLS_FAILED);
  } else {
    dtls_again(r);
  }
}

static int dtls_key_old(const dtls* d) {
  return d->state == DTLS_UP && d->rec.mode == DTLSREC_MODE_13 &&
         d->rec.tx[d->tx_epoch & 1].seq > DTLS_KEY_RECORDS;
}

void dtls_tick(dtls* d, u64 now_ms, const dtls_io* io) {
  dtls_run r = {d, now_ms, io, 0};
  if (dtls_due(d->ack.at, now_ms)) {
    dtls_send_ack(&r);
  }
  dtls_retransmit(&r);
  if (dtls_key_old(d)) {
    dtls_start_update(&r);
  }
}
