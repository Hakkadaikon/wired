#include "app/webrtc/sctp/sctp_impl.h"

/* Congestion control, RFC 9260 7.2, for the one path there is. */

static u32 sctp_cwnd_floor(const sctp* s) { return 4 * sctp_pmdcs(s); }

/* 7.2.1: min(4 * PMDCS, max(2 * PMDCS, 4344)). DTLS hides whether the
 * path is IPv4 (4404) or IPv6, so the smaller of the two. */
#define SCTP_CWND_INITIAL 4344

void sctp_cc_init(sctp* s) {
  s->cwnd     = SCTP_CWND_INITIAL;
  s->ssthresh = 0x7fffffff;
  s->pba      = 0;
  s->recovery = 0;
  s->fast_now = 0;
  s->after_to = 0;
  s->probe    = 0;
  s->t3_again = 0;
}

static void sctp_slow_start(sctp* s, u32 bytes, int full) {
  if (full && !s->recovery) {
    s->cwnd += (u32)u64_min(bytes, sctp_pmdcs(s));
  }
}

static void sctp_avoidance(sctp* s, u32 bytes, int full) {
  s->pba += bytes;
  if (s->pba < s->cwnd) {
    return;
  }
  if (!full) {
    s->pba = s->cwnd;
    return;
  }
  s->pba -= s->cwnd;
  s->cwnd += sctp_pmdcs(s);
}

/* A SACK newly acknowledged bytes; flight_before is the flight size it
 * found. */
void sctp_cc_acked(sctp* s, u32 bytes, u32 flight_before) {
  int full = flight_before >= s->cwnd;
  if (s->cwnd <= s->ssthresh) {
    sctp_slow_start(s, bytes, full);
  } else {
    sctp_avoidance(s, bytes, full);
  }
  if (s->flight + s->nrtx == 0) {
    s->pba = 0;
  }
}

/* 7.2.3. */
void sctp_cc_loss(sctp* s) {
  s->ssthresh = (u32)u64_max(s->cwnd / 2, sctp_cwnd_floor(s));
  s->cwnd     = s->ssthresh;
  s->pba      = 0;
}

void sctp_cc_timeout(sctp* s) {
  sctp_cc_loss(s);
  s->cwnd     = sctp_pmdcs(s);
  s->recovery = 0;
  s->after_to = 1;
}

/* 7.2.1: one more RTO without data has passed that was not charged yet. */
static int sctp_cc_decays(const sctp_call* c) {
  const sctp* s = c->s;
  return c->now - s->idle_at >= s->rto && s->cwnd > sctp_cwnd_floor(s);
}

/* Data was sent since the window was last reduced: a new rest begins, and
 * ssthresh becomes what the window was before it. A window that is not above
 * the floor is not reduced, and then ssthresh stays too: slow start would be
 * over after one small message otherwise. */
static void sctp_cc_rest(sctp* s) {
  if (s->idle_at < s->last_tx && s->cwnd > sctp_cwnd_floor(s)) {
    s->idle_at  = s->last_tx;
    s->ssthresh = s->cwnd;
  }
}

static int sctp_cc_resting(const sctp_call* c) {
  const sctp* s = c->s;
  return !s->flight && s->last_tx && c->now - s->last_tx >= s->rto;
}

/* 7.2.1: half the window for every RTO without data. */
void sctp_cc_idle(sctp_call* c) {
  sctp* s = c->s;
  if (!sctp_cc_resting(c)) {
    return;
  }
  sctp_cc_rest(s);
  while (sctp_cc_decays(c)) {
    s->cwnd = (u32)u64_max(s->cwnd / 2, sctp_cwnd_floor(s));
    s->idle_at += s->rto;
  }
}

void sctp_cc_path(sctp* s) {
  s->cwnd     = SCTP_CWND_INITIAL;
  s->ssthresh = 0x7fffffff;
  s->pba      = 0;
}
