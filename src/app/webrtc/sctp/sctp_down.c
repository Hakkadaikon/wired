#include "app/webrtc/sctp/sctp_impl.h"

/* Graceful shutdown: RFC 9260 9.2. */

/* With a SACK while one is owed: dcSCTP (Chrome, Firefox) does not read
 * the acknowledgment in SHUTDOWN. */
static void sctp_add_shutdown(sctp_call* c) {
  u8* p = sctp_add_ctl(c, SCTP_C_SHUTDOWN, 0, 4);
  if (p) {
    be_put_be32(p, c->s->rx_cum);
  }
  c->s->sack = c->s->sack ? SCTP_SACK_NOW : SCTP_SACK_NONE;
  sctp_arm(c, SCTP_T2, c->s->rto);
}

void sctp_add_shut_ack(sctp_call* c) {
  (void)sctp_add_ctl(c, SCTP_C_SHUT_ACK, 0, 0);
  sctp_arm(c, SCTP_T2, c->s->rto);
}

static void sctp_enter(sctp_call* c, int state) {
  c->s->state           = state;
  c->s->errors          = 0;
  c->s->tm[SCTP_THB]    = 0;
  c->s->tm[SCTP_THBACK] = 0;
  c->s->tm[SCTP_TRST]   = 0;
  c->s->tm[SCTP_TPMTU]  = 0;
}

/* SHUTDOWN-SENT: every packet with DATA gets a SHUTDOWN at once. */
static void sctp_down_data(sctp_call* c) {
  if (c->data) {
    c->s->errors = 0;
    sctp_add_shutdown(c);
  }
}

/* Everything we sent is acknowledged: the next step of the shutdown. */
static void sctp_down_drained(sctp_call* c) {
  if (c->s->state == SCTP_SHUT_PENDING) {
    sctp_enter(c, SCTP_SHUT_SENT);
    sctp_add_shutdown(c);
  } else if (c->s->state == SCTP_SHUT_RECEIVED) {
    sctp_enter(c, SCTP_SHUT_ACK_SENT);
    sctp_add_shut_ack(c);
  }
}

void sctp_down_step(sctp_call* c) {
  sctp* s = c->s;
  sctp_tx_free_to(s, s->tx_cum);
  if (s->state == SCTP_SHUT_SENT) {
    sctp_down_data(c);
  } else if (s->tx_una == s->tx_end) {
    sctp_down_drained(c);
  }
}

static void sctp_shutdown_in(sctp_call* c) {
  static const u8 next[] = {
      [SCTP_ESTABLISHED]   = SCTP_SHUT_RECEIVED,
      [SCTP_SHUT_PENDING]  = SCTP_SHUT_RECEIVED,
      [SCTP_SHUT_SENT]     = SCTP_SHUT_ACK_SENT,
      [SCTP_SHUT_RECEIVED] = SCTP_SHUT_RECEIVED,
      [SCTP_SHUT_ACK_SENT] = SCTP_SHUT_ACK_SENT,
  };
  c->s->state = next[c->s->state];
  if (c->s->state == SCTP_SHUT_ACK_SENT) {
    sctp_add_shut_ack(c);
  }
}

int sctp_on_shutdown(sctp_call* c, const sctp_chunk* k) {
  if (!sctp_ack_cum(c, be_get_be32(k->body.p))) {
    return 0;
  }
  sctp_shutdown_in(c);
  return 1;
}

int sctp_on_shut_ack(sctp_call* c, const sctp_chunk* k) {
  (void)k;
  sctp_drop(c); /* SHUTDOWN COMPLETE travels alone */
  (void)sctp_add(c, SCTP_C_SHUT_DONE, 0, 0);
  sctp_flush(c);
  sctp_die(c, SCTP_DOWN_SHUTDOWN);
  return 0;
}

int sctp_on_shut_done(sctp_call* c, const sctp_chunk* k) {
  (void)k;
  sctp_die(c, SCTP_DOWN_SHUTDOWN);
  return 0;
}

void sctp_t2(sctp_call* c) {
  if (sctp_strike(c, SCTP_MAX_RETRANS)) {
    return;
  }
  sctp_backoff(c->s);
  if (c->s->state == SCTP_SHUT_SENT) {
    sctp_add_shutdown(c);
  } else {
    sctp_add_shut_ack(c);
  }
}
