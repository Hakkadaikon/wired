#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/recovery/detect/lossdrive/lossdelay.h"

/* The delays and totals loss recovery (srvrun_recover.c) reads, and the time
 * to the next timer the poll (srvrun_polling.c) sleeps until; split off for
 * the Halstead file cap. */

/* RFC 9002 6.1.2 / A.10: loss_delay = max(kTimeThreshold *
 * max(smoothed_rtt, latest_rtt), kGranularity), in us. An estimator that
 * was never initialized (rtt_init seeds kInitialRtt, so only a bare
 * zeroed connection has smoothed_rtt 0 without a sample) skips the time
 * threshold instead: 0. The floor is twice kGranularity: send times are cut to
 * whole ms, so a packet is up to 1 ms younger than its stamp says. */
u64 srvrun_loss_delay_us(const srvrun_pth* p) {
  if (!p->rtt.have_sample && !p->rtt.smoothed_rtt) {
    return 0;
  }
  return lossdrive_loss_delay(
      p->rtt.smoothed_rtt, p->latest_rtt_ms * 1000, 2 * (u64)RTT_GRANULARITY);
}

/* RFC 9000 18.2: the peer's max_ack_delay (default 25ms), in us. */
u64 srvrun_peer_max_ack_delay_us(const srvrun_conn* c) {
  u64 p1 = c->s.sdrv.peer_max_ack_delay_p1;
  return (p1 ? p1 - 1 : 25) * 1000;
}

/* RFC 9002 2 / 7: bytes in flight -- the send sessions' STREAM slices and
 * those that left the path without an answer (srvrun_pth.away), the
 * rest of every in-flight 1-RTT packet the record counts, and, on slot 0
 * where the handshake runs, the boot flight until its keys are discarded. */
usz srvrun_bytes_in_flight(const srvrun_conn* c, int slot) {
  return c->pth[slot].acct_inflight + c->pth[slot].away_bytes +
         c->l.path[slot].sent.total_in_flight +
         (slot ? 0 : srvrun_boot_inflight(c));
}

/* The earliest deadline found so far, among those after the last tick. */
typedef struct {
  u64 tick_us;
  u64 at_us;
} srvrun_wake;

/* A deadline at or before the last tick is still there because that tick
 * could not clear it (a blocked probe, a packet that would not seal), so
 * waking for it again would spin. 0, "not armed", falls out the same way. */
static int srvrun_wake_sooner(const srvrun_wake* w, u64 at_us) {
  return at_us > w->tick_us && at_us < w->at_us;
}

static void srvrun_wake_note(srvrun_wake* w, u64 at_us) {
  if (srvrun_wake_sooner(w, at_us)) {
    w->at_us = at_us;
  }
}

/* Data held by cwnd or credit needs no wake: the ACK or credit frame that
 * lets it go is one. The slots are walked only if the pacer's time would
 * win. */
static void srvrun_wake_stream(srvrun_wake* w, srvrun_conn* c, int slot) {
  u64 at = srvrun_pace_stream_at_us(c, slot);
  if (srvrun_wake_sooner(w, at) && srvrun_mp_stream_ready(c, slot)) {
    w->at_us = at;
  }
}

/* The time is compared first: srvrun_pto_armed walks the sent record and the
 * send sessions. */
static void srvrun_wake_pto(srvrun_wake* w, const srvrun_conn* c, int slot) {
  u64 at = srvrun_pto_at_ms(c, slot) * 1000;
  if (srvrun_wake_sooner(w, at) && srvrun_pto_armed(c, slot)) {
    w->at_us = at;
  }
}

static void srvrun_wake_path(srvrun_wake* w, srvrun_conn* c, int slot) {
  srvrun_wake_note(w, srvrun_loss_at_ms(c, slot) * 1000);
  srvrun_wake_pto(w, c, slot);
  srvrun_wake_stream(w, c, slot);
}

/* An ACK is owed on a path that is not in use, too (srvrun_mp_waiting). */
static void srvrun_wake_acks(srvrun_wake* w, const srvrun_conn* c) {
  for (int i = 0; i < c->mp.n; i++) {
    srvrun_wake_note(w, srvrun_ack_at_ms(c, i) * 1000);
  }
}

static void srvrun_wake_up_conn(srvrun_wake* w, srvrun_conn* c) {
  if (!c->up) {
    return;
  }
  srvrun_wake_note(w, c->l.ackst.reconfirm_at_ms * 1000);
  for (int i = srvrun_pth_next(c, 0); i < c->mp.n;
       i     = srvrun_pth_next(c, i + 1)) {
    srvrun_wake_path(w, c, i);
  }
  srvrun_wake_acks(w, c);
}

/* A closing connection sends nothing on a tick (srvrun_closing_tick). The
 * boot timer also runs before the slot is up (srvrun_hrr_pending). */
static void srvrun_wake_conn(srvrun_wake* w, srvrun_conn* c) {
  if (c->closing) {
    return;
  }
  srvrun_wake_note(w, srvrun_boot_pto_at_ms(c) * 1000);
  srvrun_wake_up_conn(w, c);
}

/* Stops once the wait is down to its floor. */
static void srvrun_wake_dgring(
    srvrun_wake* w, wired_srvrun_env* env, const srvrun_state* st, u64 now_us) {
  for (usz i = 0; i < env->dgring_n && w->at_us > now_us + SRVRUN_WAKE_MIN_US;
       i++) {
    srvrun_wake_note(w, srvrun_dgring_at_us(env, st, i));
  }
}

u64 srvrun_poll_timeout_us(
    wired_srvrun_env* env, const srvrun_state* st, u64 now_us) {
  srvrun_wake w = {env->tick_us, now_us + (u64)SRVRUN_PTO_MS * 1000};
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    srvrun_wake_conn(&w, &st->conns[i]);
  }
  srvrun_wake_dgring(&w, env, st, now_us);
  return w.at_us > now_us ? w.at_us - now_us : SRVRUN_WAKE_MIN_US;
}
