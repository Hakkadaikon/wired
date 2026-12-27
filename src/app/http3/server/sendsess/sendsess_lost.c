#include "app/http3/server/sendsess/sendsess_impl.h"

static int sendsess_lost_by_time(
    const wired_sent_slice* e, u64 now_ms, u64 loss_delay_us);
static int sendsess_lost_eligible(const wired_sent_slice* e, u64 largest_acked);
static int sendsess_lost(
    const wired_sent_slice* e,
    u64                     largest_acked,
    u64                     now_ms,
    u64                     loss_delay_us);
static int  sendsess_requeue(wired_sendsess* s, usz i, u64 pn1);
static int  sendsess_forget_queued(wired_sendsess* s, usz i, int slot);
static int  sendsess_forget_logged(wired_sendsess* s, usz i, int slot);
static void sendsess_report_lost(
    const wired_sendsess*      s,
    const wired_sent_slice*    e,
    wired_sendsess_lost_slice* lost,
    usz                        cap,
    usz                        i);
static void sendsess_copy(wired_sendsess* s, int i);

/* RFC 9002 6.1.2 / A.10: 1 if in-flight entry e was sent at or before
 * now - loss_delay (the caller's max(kTimeThreshold * max(smoothed_rtt,
 * latest_rtt), kGranularity), lossdrive_loss_delay). loss_delay_us == 0 (no
 * RTT sample yet) always reads not-lost -- the packet threshold alone still
 * applies via sendsess_lost. */
static int sendsess_lost_by_time(
    const wired_sent_slice* e, u64 now_ms, u64 loss_delay_us) {
  return loss_delay_us && e->sent_ms * 1000 + loss_delay_us <= now_ms * 1000;
}

/* RFC 9002 6.1: "A packet is declared lost if it meets all of the following
 * conditions: The packet is unacknowledged, in flight, and was sent prior
 * to an acknowledged packet. [...] The acknowledgment indicates that a
 * packet sent later was delivered" -- a packet can only be DECLARED lost
 * once some packet sent AFTER it has already been acknowledged; e->pn <
 * largest_acked is that prerequisite, required before EITHER the packet or
 * time threshold below applies. Without it, a burst of packets sent in one
 * step (their sent_ms all equal) trips the time threshold the moment
 * elapsed time alone exceeds 9/8*RTT, even though none of them are
 * actually behind an ACK yet (RFC 9002 6.1.2's own text ties the time
 * threshold to the same "sent prior to an acknowledged packet" premise as
 * 6.1.1, it does not stand alone). Numbers of different paths have no order,
 * so e must be on largest_acked's path; PNKEY_LOST is below no key. */
static int sendsess_lost_eligible(
    const wired_sent_slice* e, u64 largest_acked) {
  return e->inflight && e->pn < largest_acked &&
         pnkey_slot(e->pn) == pnkey_slot(largest_acked);
}

static int sendsess_lost(
    const wired_sent_slice* e,
    u64                     largest_acked,
    u64                     now_ms,
    u64                     loss_delay_us) {
  if (!sendsess_lost_eligible(e, largest_acked)) {
    return 0;
  }
  return loss_by_packet(largest_acked, e->pn) ||
         sendsess_lost_by_time(e, now_ms, loss_delay_us);
}

/* Move log entry i's slice to the requeue under pn1 (sendsess_push). Returns
 * 0 if that is full: the entry stays in flight and the next pass picks it up
 * again. */
static int sendsess_requeue(wired_sendsess* s, usz i, u64 pn1) {
  if (!sendsess_push(s, &s->log[i].sl, pn1)) {
    return 0;
  }
  sendsess_clear_inflight(s, i);
  return 1;
}

/* Report one lost slice to the caller's array (skipped without one). */
static void sendsess_report_lost(
    const wired_sendsess*      s,
    const wired_sent_slice*    e,
    wired_sendsess_lost_slice* lost,
    usz                        cap,
    usz                        i) {
  if (!lost || i >= cap) {
    return;
  }
  lost[i] = (wired_sendsess_lost_slice){
      e->pn, wired_sendsess_stream_offset(s, &e->sl), e->sl.len, e->sl.fin,
      e->sent_ms};
}

usz wired_sendsess_detect_lost(
    wired_sendsess*            s,
    u64                        largest_acked,
    u64                        now_ms,
    u64                        loss_delay_us,
    wired_sendsess_lost_slice* lost,
    usz                        cap) {
  usz n = 0;
  for (usz i = 0; i < s->log_hi; i++) {
    if (sendsess_lost(&s->log[i], largest_acked, now_ms, loss_delay_us)) {
      sendsess_report_lost(s, &s->log[i], lost, cap, n);
      (void)sendsess_requeue(s, i, s->log[i].pn + 1);
      n++;
    }
  }
  return n;
}

usz wired_sendsess_requeue_slot(wired_sendsess* s, int slot) {
  usz n = 0;
  for (usz i = 0; i < s->log_hi; i++) {
    if (sendsess_live_on(&s->log[i], slot)) {
      n += (usz)sendsess_requeue(s, i, s->log[i].pn + 1);
    }
  }
  return n;
}

/* Requeue entry i no longer names its lost packet if that was on slot (an
 * unknown one, 0, reads as PNKEY_LOST: on no slot). */
static int sendsess_forget_queued(wired_sendsess* s, usz i, int slot) {
  if (!pnkey_on(s->requeue_pn[i] - 1, slot)) {
    return 0;
  }
  s->requeue_pn[i] = 0;
  return 1;
}

/* Log entry i, if in flight on slot, waits for a resend without a packet
 * number: in the requeue, or in its place if that is full. */
static int sendsess_forget_logged(wired_sendsess* s, usz i, int slot) {
  wired_sent_slice* e = &s->log[i];
  if (!sendsess_live_on(e, slot)) {
    return 0;
  }
  if (!sendsess_requeue(s, i, 0)) {
    sendsess_bytes_out(s, slot, e->sl.len);
    e->pn = PNKEY_LOST;
    s->lost_n++;
  }
  return 1;
}

usz wired_sendsess_forget(wired_sendsess* s, int slot) {
  usz n = 0;
  for (usz i = 0; i < s->requeue_n; i++) {
    n += (usz)sendsess_forget_queued(s, i, slot);
  }
  for (usz i = 0; i < s->log_hi; i++) {
    n += (usz)sendsess_forget_logged(s, i, slot);
  }
  return n;
}

/* Queue a copy of log entry i for a probe resend; the entry itself stays
 * in flight. Nothing is queued for i < 0 or a full requeue. */
static void sendsess_copy(wired_sendsess* s, int i) {
  if (i >= 0) {
    (void)sendsess_push(s, &s->log[(usz)i].sl, s->log[(usz)i].pn + 1);
  }
}

/* RFC 9002 6.2: a PTO is not a loss, so the probed packets stay in flight;
 * 6.2.4: up to two probe datagrams, the two oldest in-flight slices. */
int wired_sendsess_pto_probe(wired_sendsess* s, int slot) {
  int a = sendsess_oldest(s, slot, -1);
  if (a < 0 || s->requeue_n) {
    return 0;
  }
  sendsess_copy(s, a);
  sendsess_copy(s, sendsess_oldest(s, slot, a));
  return 1;
}

int wired_sendsess_pto_fire(wired_sendsess* s, int slot, int max) {
  if (sendsess_oldest(s, slot, -1) < 0) {
    return 1;
  }
  if (s->pto_count >= max) {
    return 0;
  }
  s->pto_count++;
  (void)wired_sendsess_pto_probe(s, slot);
  return 1;
}
