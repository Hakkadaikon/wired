#include "app/webrtc/sctp/sctp_impl.h"
#include "common/platform/rng/rng.h"

/* Fault management: RFC 9260 8.1, 8.3. */

int sctp_strike(sctp_call* c, u32 max) {
  if (++c->s->errors <= max) {
    return 0;
  }
  sctp_die(c, SCTP_DOWN_TIMEOUT);
  return 1;
}

void sctp_backoff(sctp* s) { s->rto = u64_min(2 * s->rto, SCTP_RTO_MAX); }

int sctp_on_hb(sctp_call* c, const sctp_chunk* k) {
  u8* p = sctp_add_ctl(c, SCTP_C_HB_ACK, 0, k->body.n);
  if (p) {
    bytes_memcpy(p, k->body.p, k->body.n);
  }
  return 1;
}

/* HB.interval + RTO, jittered by half the RTO either way. */
void sctp_hb_arm(sctp_call* c) {
  u32 r = 0;
  (void)rng_bytes((u8*)&r, sizeof r);
  sctp_arm(c, SCTP_THB, SCTP_HB_INTERVAL + c->s->rto / 2 + r % (c->s->rto + 1));
}

/* Nothing to send, or T3 would be asking already. */
static int sctp_idle(const sctp_call* c) {
  return c->s->tx_una == c->s->tx_end &&
         c->now - c->s->last_tx >= SCTP_HB_INTERVAL;
}

/* The info is ours to recognize: 8 random bytes, then the time. */
static void sctp_hb_send(sctp_call* c) {
  sctp* s = c->s;
  u8*   p = sctp_add_ctl(c, SCTP_C_HB, 0, 4 + sizeof s->hb);
  if (!p || !rng_bytes(s->hb, 8)) {
    return;
  }
  be_put_be64(s->hb + 8, c->now);
  sctp_put_tlv(p, 1, 4 + sizeof s->hb);
  bytes_memcpy(p + 4, s->hb, sizeof s->hb);
  sctp_arm(c, SCTP_THBACK, s->rto);
}

void sctp_thb(sctp_call* c) {
  if (sctp_idle(c) && sctp_in(c->s, SCTP_IN_SENDS)) {
    sctp_hb_send(c);
  }
  sctp_hb_arm(c);
}

void sctp_thback(sctp_call* c) {
  if (!sctp_strike(c, SCTP_MAX_RETRANS)) {
    sctp_backoff(c->s);
  }
}

static int sctp_hb_ours(const sctp* s, wired_span body) {
  return s->tm[SCTP_THBACK] && body.n >= 4 + sizeof s->hb &&
         bytes_span_eq(
             wired_span_of(s->hb, sizeof s->hb),
             bytes_sub(body, 4, 4 + sizeof s->hb));
}

/* A late or forged answer changes nothing. */
int sctp_on_hb_ack(sctp_call* c, const sctp_chunk* k) {
  sctp* s = c->s;
  if (sctp_pm_ack(c, k->body) || !sctp_hb_ours(s, k->body)) {
    return 1;
  }
  sctp_rtt_sample(s, c->now - be_get_be64(s->hb + 8));
  s->errors          = 0;
  s->tm[SCTP_THBACK] = 0;
  return 1;
}
