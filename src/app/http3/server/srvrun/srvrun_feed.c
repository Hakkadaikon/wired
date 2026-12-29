#include "app/http3/server/srvrun/srvrun_impl.h"

static usz srvrun_reap_losses_resps(
    const srvrun_cfg* cfg,
    srvrun_conn*      c,
    int               slot,
    u64               now_ms,
    srvrun_loss_span* span);
static int srvrun_pmtu_probe_in_range(const srvrun_pth* p, u64 lo, u64 hi);
static int srvrun_acked_between(const srvloop_path* p, u64 lo, u64 hi);
static int srvrun_cc_fresh(
    const srvrun_conn* c, int slot, const sentmeta_pkt* p);
static int  srvrun_ackstep_grows(const srvrun_pth* p);
static void srvrun_ackstep_rtt(srvrun_conn* c, int slot, u64 now_ms);

/* The resp[] half of the loss pass. */
static usz srvrun_reap_losses_resps(
    const srvrun_cfg* cfg,
    srvrun_conn*      c,
    int               slot,
    u64               now_ms,
    srvrun_loss_span* span) {
  usz lost = 0;
  for (usz i = 0; i < SRVRUN_RESP_SLOTS; i++) {
    if (c->resp[i].in_use) {
      lost += srvrun_reap_losses(
          cfg, c, slot, &c->resp[i].sess, c->resp[i].stream_id, now_ms, span);
    }
  }
  return lost;
}

/* The whole-connection loss pass: every in-use send session, wtsend and
 * resp[] alike. Runs once per srvrun_feed_acks batch, never per range. */
usz srvrun_reap_losses_all(
    const srvrun_cfg* cfg,
    srvrun_conn*      c,
    int               slot,
    u64               now_ms,
    srvrun_loss_span* span) {
  return srvrun_reap_losses_wt(cfg, c, slot, now_ms, span) +
         srvrun_reap_losses_resps(cfg, c, slot, now_ms, span);
}

/* 1 if [lo,hi] covers c's one outstanding DPLPMTUD probe pn -- the probe
 * lives outside every resp[]/wtsend[] send-session log (srvrun_conn's own
 * pmtu_probe_pn doc), so this is a separate branch from the range-based
 * loss detection above, not a change to it. */
static int srvrun_pmtu_probe_in_range(const srvrun_pth* p, u64 lo, u64 hi) {
  return srvrun_pmtu_probe_outstanding(p) && p->pmtu_probe_pn >= lo &&
         p->pmtu_probe_pn <= hi;
}

/* RFC 8899 5.1.3: an acked probe raises the validated PMTU (pmtu_on_ack)
 * and resolves the outstanding tracking, letting the next opportunity start
 * a new probe. Entirely independent of the resp[]/wtsend[] ACK accounting
 * above -- a probe's pn belongs to neither log. */
void srvrun_pmtu_reap_ack(srvrun_conn* c, u64 lo, u64 hi) {
  int         slot = pnkey_slot(hi);
  srvrun_pth* p    = &c->pth[slot];
  if (!srvrun_pmtu_probe_in_range(p, lo, hi)) {
    return;
  }
  pmtu_on_ack(&p->pmtu, p->pmtu_probe_size);
  srvrun_pmtu_probe_clear(p);
  srvrun_pmtu_rechunk(c, slot); /* armed sessions use the new size too */
}

/* Broadcast one ACK range's accounting to every in-flight send session
 * (resp[] and wtsend alike), after raising the largest_acked of the path the
 * keys lo and hi are of (RFC 9002 6.1.1: one packet number space, one
 * largest_acked -- never regresses). A new largest is a packet newly
 * acknowledged (A.7) even if the full record never held it, and maybe the only
 * sign that the path answers again. Accounting only -- no loss pass. */
void srvrun_feed_ack_range(srvrun_conn* c, u64 lo, u64 hi) {
  srvrun_pth* p = &c->pth[pnkey_slot(hi)];
  p->any_acked  = 1;
  if (hi > p->largest_acked) {
    p->largest_acked = hi;
    c->acct_acked    = c->acct_consumed;
    srvrun_mp_note_ack(c, pnkey_slot(hi));
  }
  srvrun_ack_range_wt(c, lo, hi);
  srvrun_ack_range_resps(c, lo, hi);
  srvrun_rst_ack(c, lo, hi);
  srvrun_pmtu_reap_ack(c, lo, hi);
}

/* RFC 9002 B.5 InCongestionRecovery(sent_ms): sent at or before the
 * current recovery period began, even once an ACK has exited it. BBR keeps
 * no recovery period of its own (its samples are fed regardless,
 * cc_on_ack). */
int srvrun_cc_recovering(const srvrun_pth* p, u64 sent_ms) {
  return p->cc.algo != CC_ALGO_BBR && cc_in_period(&p->cc, sent_ms);
}

/* An in-flight packet this step acks; RFC 9000 9.4: not one sent before cc
 * was reset for a new path. */
static int srvrun_cc_fresh(
    const srvrun_conn* c, int slot, const sentmeta_pkt* p) {
  return p->in_flight && p->pn >= c->pth[slot].mig.cc_from_pn &&
         srvrun_pn_acked(&c->l.path[slot], p->pn);
}

/* One packet this step newly acks into the step scratch: the ECN bound
 * and CE send time (RFC 9000 13.4.2.1 / RFC 9002 B.4), and unless it was
 * sent before the recovery period its bytes for growth (B.5). */
void srvrun_ackstep_note(srvrun_pth* p, u64 sent_ms, u64 bytes) {
  srvrun_ackstep* s = &p->ackstep;
  s->newly++;
  s->newest_ms = u64_max(s->newest_ms, sent_ms);
  if (!srvrun_cc_recovering(p, sent_ms)) {
    s->cc_bytes += bytes;
    s->cc_sent_ms = u64_max(s->cc_sent_ms, sent_ms);
  }
}

/* RFC 9406 4.2: one RTT sample per step (one even if the step carries
 * several ACK frames), from the newest packet it newly acks; the step's
 * largest acknowledged marks the round boundary. */
static void srvrun_ackstep_rtt(srvrun_conn* c, int slot, u64 now_ms) {
  const srvrun_pth* p = &c->pth[slot];
  if (p->ackstep.newly) {
    srvrun_hystart_ack(c, p->largest_acked, p->ackstep.newest_ms, now_ms);
  }
}

/* RFC 9002 A.7 / B.5: the packets the step's ACKs newly acknowledge --
 * STREAM, DATAGRAM, control frames, PMTU probes alike -- by their full
 * sent_bytes. Runs before srvrun_rec_on_acks reclaims them from the
 * record; a STREAM packet the full record refused is noted by its send
 * session instead (srvrun_ackstep_unrecorded). */
void srvrun_ackstep_scan(srvrun_conn* c, int slot, u64 now_ms) {
  const sentmeta* m = &c->l.path[slot].sent;
  for (usz i = sentmeta_next(m, 0); i < SENTMETA_CAP;
       i     = sentmeta_next(m, i + 1)) {
    const sentmeta_pkt* p = &m->pkts[i];
    if (srvrun_cc_fresh(c, slot, p)) {
      srvrun_ackstep_note(&c->pth[slot], p->time_sent, p->sent_bytes);
    }
  }
  srvrun_ackstep_rtt(c, slot, now_ms);
}

/* The step's bytes still grow cwnd after its loss pass and ECN response. */
static int srvrun_ackstep_grows(const srvrun_pth* p) {
  return p->ackstep.cc_bytes && !srvrun_cc_recovering(p, p->ackstep.cc_sent_ms);
}

/* RFC 9002 A.7 OnPacketsAcked, after the loss pass: one cc_on_ack for the
 * whole step, so congestion avoidance's mss * acked / cwnd is not
 * truncated per part (HyStart++'s CSS divisor applies, srvrun_css_acked).
 * A recovery period the step itself started began at now, after every
 * packet it acks, so re-checking the newest one drops them all (B.5). */
void srvrun_ackstep_grow(srvrun_pth* p, u64 now_ms) {
  p->cc.srtt_ms = p->srtt_ms; /* RFC 9438 4.2: CUBIC looks one RTT ahead */
  if (srvrun_ackstep_grows(p)) {
    cc_on_ack(
        &p->cc, srvrun_css_acked(p, p->ackstep.cc_bytes), p->ackstep.cc_sent_ms,
        now_ms);
  }
}

/* Consume a step's ACK ranges, THEN run one loss pass over the whole
 * path. The two-phase order is load-bearing in both directions:
 * (a) reaping per range mis-fires -- an ACK frame's ranges arrive
 * largest-first, so a reap right after range 0 sees the lower ranges'
 * packets as unacked-behind-largest and spuriously requeues them (a real
 * quic-go client's ACKs for streams 4/8 once re-sent ~35KB of stream 0's
 * already-delivered body this way); (b) reaping only sessions the peer
 * has acked leaves a one-shot round whose only packet was dropped -- so
 * no session-local ACK can ever arrive -- undeclared for tens of seconds
 * (RFC 9002 6.1's "sent prior to an acknowledged packet" is about the
 * connection's packet number space, not one session's own ACK history;
 * the s3-voice-loss qlog caught exactly this on chat relay streams). */
/* RFC 9000 13.4.2: validate and consume this step's ECN feedback, only
 * when the step raised largest_acked (13.4.2.1: an endpoint MUST NOT fail
 * validation on a reordered ACK that does not). Every packet this server
 * sends is ECT(0)-marked (wired_udp_ect0_enable on the listen socket), so
 * l.tx_pn -- at or above the 1-RTT packets sealed so far (purposely
 * skipped numbers included, RFC 9000 21.4) -- bounds the ECT(0) counts the
 * peer can truthfully report, and the packets the step newly acked
 * (ackstep.newly) bound the increase from below. A step whose ACKs carried no
 * ECN counts while marked packets are out fails validation instead
 * (13.4.2.1: the path or peer dropped the marks). A failed validation
 * also stops marking this path's packets (srvrun_ecn_unmarked). */
void srvrun_feed_ecn(
    srvrun_pth* h, const srvloop_path* p, u64 largest_before, u64 now_ms) {
  if (h->largest_acked <= largest_before) {
    return;
  }
  if (!p->ecn_ack_seen) {
    ecn_track_on_missing(&h->ecn, p->tx_pn);
    return;
  }
  ecn_report r = {
      {p->ecn_ack_ce, p->ecn_ack_ect0},
      p->ecn_ack_ect1,
      p->tx_pn,
      h->ackstep.newly};
  ecn_track_on_counts(&h->ecn, &h->cc, &r, h->ackstep.newest_ms, now_ms);
}

/* 1 if this step's ACK frame acknowledges some pn strictly between lo and
 * hi -- or may have: a full ack_lo[] array means ranges past it (the lowest
 * pns, srvloop_push_ack / ack_decode keep only the first 32) were dropped
 * unseen, so the answer is unknown and counted as a hit. */
static int srvrun_acked_between(const srvloop_path* p, u64 lo, u64 hi) {
  int hit = p->ack_n >= sizeof p->ack_lo / sizeof p->ack_lo[0];
  for (usz i = 0; i < p->ack_n; i++) {
    hit |= p->ack_lo[i] < hi && p->ack_hi[i] > lo;
  }
  return hit;
}

/* RFC 9002 7.6.2: no packet sent between the batch's oldest and newest
 * lost ones was acknowledged. Every earlier step's ACK is at most
 * largest_before, so requiring that below lo_pn leaves only this step's
 * own ranges to check. ponytail: a period overlapping an earlier step's
 * ACK is never declared (the SHOULD is missed, never falsely met); keep a
 * per-pn acked record if that ever matters. */
int srvrun_loss_unbroken(
    const srvloop_path* p, const srvrun_loss_span* s, u64 largest_before) {
  return largest_before < s->lo_pn &&
         !srvrun_acked_between(p, s->lo_pn, s->hi_pn);
}

/* RFC 9002 7.6.2: the period must start after the first RTT sample and
 * span (smoothed_rtt + max(4*rttvar, kGranularity) + max_ack_delay) x
 * kPersistentCongestionThreshold. Two distinct packets are implied: the
 * PTO is at least kGranularity, so a zero span never qualifies. */
int srvrun_loss_long(
    const srvrun_conn* c, int slot, const srvrun_loss_span* s) {
  const srvrun_pth* p = &c->pth[slot];
  return p->rtt.have_sample && s->lo_pn >= p->rtt_from_pn &&
         cc_persistent(
             (s->newest_ms - s->oldest_ms) * 1000,
             rtt_pto(&p->rtt, srvrun_peer_max_ack_delay_us(c)));
}
