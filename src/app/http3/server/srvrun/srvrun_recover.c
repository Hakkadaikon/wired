#include "app/http3/server/srvrun/srvrun_impl.h"
#include "transport/recovery/detect/lossdrive/lossdelay.h"
#include "transport/recovery/detect/recovery/lossdetect.h"

/** RFC 9002 A.7: what one step's ACK ranges newly acknowledged in the
 * sent-packet record (wired_srvloop.sent). */
typedef struct {
  u64 largest;      /**< the sample frame's Largest Acknowledged */
  int largest_hit;  /**< 1 once largest was newly acknowledged */
  u64 largest_sent; /**< its send time, ms */
  int eliciting;    /**< 1 once a newly acked packet was ack-eliciting */
  int any;          /**< 1 once any packet was newly acknowledged */
} srvrun_rec_acked;

static int  srvrun_rec_in(const sentmeta_pkt* p, u64 lo, u64 hi);
static void srvrun_rec_take(sentmeta* m, usz i, srvrun_rec_acked* a);
static void srvrun_rec_ack_range(
    sentmeta* m, u64 lo, u64 hi, srvrun_rec_acked* a);
static int  srvrun_rec_samples(const srvrun_pth* p, const srvrun_rec_acked* a);
static u64  srvrun_rec_ack_delay_us(const srvrun_conn* c, int slot);
static void srvrun_rec_note(
    srvrun_conn* c, int slot, const srvrun_rec_acked* a, u64 now_ms);
static u64 srvrun_rec_largest(const srvloop_path* p);
static int srvrun_rec_eligible(const sentmeta_pkt* p, u64 largest_acked);
static int srvrun_rec_lost(
    const sentmeta_pkt* p, u64 largest_acked, u64 now_us, u64 delay_us);
static void srvrun_rec_arm(srvrun_pth* p, u64 at_us);
static void srvrun_rec_check(
    sentmeta* m, srvrun_pth* h, usz i, u64 now_us, u64 delay_us);

/* RFC 9000 19.3: the sample frame's ACK Delay field scaled by the peer's
 * ack_delay_exponent (default 3), in us. */
static u64 srvrun_rec_ack_delay_us(const srvrun_conn* c, int slot) {
  u64 p1 = c->s.sdrv.peer_ack_delay_exponent_p1;
  return c->l.path[slot].delay_raw << (p1 ? p1 - 1 : 3);
}

static int srvrun_rec_in(const sentmeta_pkt* p, u64 lo, u64 hi) {
  return p->used && p->pn >= lo && p->pn <= hi;
}

/* A.7 DetectAndRemoveAckedPackets for record slot i. */
static void srvrun_rec_take(sentmeta* m, usz i, srvrun_rec_acked* a) {
  a->eliciting |= m->pkts[i].ack_eliciting;
  a->any = 1;
  if (m->pkts[i].pn == a->largest) {
    a->largest_hit  = 1;
    a->largest_sent = m->pkts[i].time_sent;
  }
  sentmeta_reclaim(m, i);
}

static void srvrun_rec_ack_range(
    sentmeta* m, u64 lo, u64 hi, srvrun_rec_acked* a) {
  for (usz i = sentmeta_next(m, 0); i < SENTMETA_CAP;
       i     = sentmeta_next(m, i + 1)) {
    if (srvrun_rec_in(&m->pkts[i], lo, hi)) {
      srvrun_rec_take(m, i, a);
    }
  }
}

/* RFC 9002 5.1 / A.7: sample only when the frame's largest acknowledged is
 * newly acknowledged and some newly acknowledged packet is ack-eliciting;
 * RFC 9000 9.4: never from a packet sent before the estimator was reset
 * for a new path (below mig.cc_from_pn). */
static int srvrun_rec_samples(const srvrun_pth* p, const srvrun_rec_acked* a) {
  return a->largest_hit && a->eliciting && a->largest >= p->mig.cc_from_pn;
}

/* The largest Largest Acknowledged among the step's ACK frames -- the
 * highest range end, since each frame's first range ends at its own. */
static u64 srvrun_rec_largest(const srvloop_path* p) {
  u64 largest = 0;
  for (usz i = 0; i < p->ack_n; i++) {
    largest = u64_max(largest, p->ack_hi[i]);
  }
  return largest;
}

/* The step's A.7 outcome: any newly acked packet resets pto_count (a
 * server always does, PeerCompletedAddressValidation), and a qualifying
 * frame yields the one RTT sample. */
static void srvrun_rec_note(
    srvrun_conn* c, int slot, const srvrun_rec_acked* a, u64 now_ms) {
  if (a->any) {
    c->l.path[slot].pto_count = 0;
  }
  if (srvrun_rec_samples(&c->pth[slot], a)) {
    srvrun_rtt_update(
        c, slot, now_ms - a->largest_sent, srvrun_rec_ack_delay_us(c, slot));
  }
}

/* RFC 9002 A.7 OnAckReceived over the sent-packet record: drop every newly
 * acknowledged packet (bytes in flight shrink with it), reset pto_count,
 * and take this step's one RTT sample, adjusted by the peer's ACK Delay
 * (5.3). */
void srvrun_rec_on_acks(srvrun_conn* c, int slot, u64 now_ms) {
  srvloop_path*    p = &c->l.path[slot];
  srvrun_rec_acked a = {srvrun_rec_largest(p), 0, 0, 0, 0};
  for (usz i = 0; i < p->ack_n; i++) {
    srvrun_rec_ack_range(&p->sent, p->ack_lo[i], p->ack_hi[i], &a);
  }
  srvrun_rec_note(c, slot, &a, now_ms);
}

/* A.10: only packets below the largest acknowledged are candidates. */
static int srvrun_rec_eligible(const sentmeta_pkt* p, u64 largest_acked) {
  return p->used && p->pn < largest_acked;
}

/* A.10: past kPacketThreshold, or sent at or before now - loss_delay (a 0
 * delay -- no estimator -- leaves the time threshold out). */
static int srvrun_rec_lost(
    const sentmeta_pkt* p, u64 largest_acked, u64 now_us, u64 delay_us) {
  return loss_by_packet(largest_acked, p->pn) ||
         (delay_us && p->time_sent * 1000 + delay_us <= now_us);
}

/* A.10: loss_time = min over the not-yet-lost of time_sent + loss_delay. */
static void srvrun_rec_arm(srvrun_pth* p, u64 at_us) {
  if (!p->loss_time_us || at_us < p->loss_time_us) {
    p->loss_time_us = at_us;
  }
}

static void srvrun_rec_check(
    sentmeta* m, srvrun_pth* h, usz i, u64 now_us, u64 delay_us) {
  const sentmeta_pkt* p = &m->pkts[i];
  if (srvrun_rec_lost(p, h->largest_acked, now_us, delay_us)) {
    sentmeta_reclaim(m, i);
    return;
  }
  srvrun_rec_arm(h, p->time_sent * 1000 + delay_us);
}

/* RFC 9002 A.10 DetectAndRemoveLostPackets over the sent-packet record:
 * lost packets leave bytes in flight, and the earliest time a remaining
 * candidate could be declared lost arms the loss timer (6.1.2: "a timer
 * SHOULD be set for the remaining time"); 0 disarms it. The send sessions'
 * own pass (srvrun_reap_losses_all) requeues the STREAM data. */
static void srvrun_rec_detect_scan(sentmeta* m, srvrun_pth* h, u64 now_ms) {
  u64 delay_us = srvrun_loss_delay_us(h);
  for (usz i = sentmeta_next(m, 0); i < SENTMETA_CAP;
       i     = sentmeta_next(m, i + 1)) {
    if (srvrun_rec_eligible(&m->pkts[i], h->largest_acked)) {
      srvrun_rec_check(m, h, i, now_ms * 1000, delay_us);
    }
  }
}

void srvrun_rec_detect(srvrun_conn* c, int slot, u64 now_ms) {
  sentmeta* m               = &c->l.path[slot].sent;
  c->pth[slot].loss_time_us = 0;
  /* an empty record has no candidate and arms nothing */
  if (m->count) {
    srvrun_rec_detect_scan(m, &c->pth[slot], now_ms);
  }
}
